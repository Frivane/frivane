# Frivane 0.3.52

Frivane is a self-hosted tunnel: you install a server you control and connect your own devices. There is no central service and no account. Programs, packages and commands keep the name `aegis`.

0.3.52 is a security and reliability release. It hardens the server against one source crowding out everyone else, keeps the Mac on QUIC instead of falling back to HTTP/2 for good, keeps Android's tunnel closed to the open network when the connection drops, and stops a forged message on the path from switching off a device.

## Downloads

- **Linux** (Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8; x86_64 and arm64): `.deb`, `.rpm` and `.tar.gz` packages, including the Linux desktop packages `aegis-desktop`.
- **macOS**: `Frivane-macOS-72.zip`. Signed with Developer ID and notarized by Apple.
- **Android 10+** (arm64): `Frivane-Android-0.3.52-r8.apk`. It installs over 0.3.51 as an update; the device keeps its enrolment and needs no new invitation.

## Verify

- Linux: `SHA256SUMS-linux` lists every Linux file. The four release manifests `release.manifest.json`, `release.manifest-aarch64.json`, `client-release.manifest.json` and `client-release.manifest-aarch64.json` are signed (`.sig`) with the Ed25519 release key in `scripts/release-ed25519-public.pem`:
  `openssl pkeyutl -verify -pubin -inkey release-ed25519-public.pem -rawin -in release.manifest.json -sigfile release.manifest.json.sig`
- The desktop manifest `desktop-release.manifest.json` and its signature are part of the release, so the one-line installer `get-frivane.sh` finds every file it downloads.
- macOS and Android: `SHA256SUMS-macos-android`.

## Security

Report vulnerabilities privately: **Security → Report a vulnerability** in this repository.

Windows is not part of this release.

## What is new

### The server stays open to everyone when one source pushes hard

- A full history of failed logins no longer locks out clients that never failed. Failures are counted per IPv4 address or per IPv6 /64, a source that is not tracked is never refused, and a full history replaces an older entry instead of refusing newcomers.
- The socket and inner TLS quotas charge a whole IPv6 /64 as one client. One /64 can no longer hold every connection of the server.
- The journal of invitation lookups uses the same bounded history: one budget per IPv4 address or IPv6 /64, replacement instead of refusal when full. A burst from one network no longer makes invitations unredeemable for everyone else.
- A first hop keeps one source from filling it. A UDP prefix (IPv4 /24 or IPv6 /64) holds at most a quarter of the association table, and a TCP source at most a quarter of the connections, 256 by default. Both bounds can be configured.
- An exit treats the operator's first hops as many clients, not one. Their addresses come from the signed fleet list the owner already publishes, re-read every minute. They are never banned or counted as one client and share three quarters of each pool, while direct clients keep the rest. `first_hop_peers` covers a first hop that connects from another address than it listens on.
- On enrolled QUIC, a device that the registry refuses no longer bans its address. Good devices behind the same NAT keep their login.

### A forged message on the path cannot switch a device off

Until the server is verified, a TLS alert is a few clear bytes that anyone on the path can write. The client now treats an alert that ends its own handshake as a cut carrier and tries the next one; only a reason named by the verified server refuses the device. On QUIC, the bundled `quinn-proto` drops Initial packets on an established client, so a close forged from the clear connection ID is ignored. Android ignores refusals saved by older clients and asks the server again.

### macOS: QUIC by default, and no getting stuck on HTTP/2

- The Mac app is built with QUIC and UDP over QUIC in its default feature set, like Android. Voice, DNS and application QUIC travel as datagrams on the enrolled QUIC connection, and an invitation to a server that offers QUIC is accepted.
- One answer without datagrams no longer pins the whole session to HTTP/2. A relay decides on datagrams when it reads the request; if the packet with the client's settings was lost or late, the answer names none. Two such answers in a row now rest QUIC for a minute, and a fallback that QUIC did not cause is not remembered. HTTP/2 remembered by earlier builds with nothing held against QUIC is dropped on the first start. A QUIC connection that actually fails is still left and remembered.
- DNS over QUIC shares one kept framed UDP channel instead of opening a connection per question, and lease renewals use the relay's kept channel.
- The first page after a network change loads on the first try, and stranded QUIC dials stay within the relay's limit of 32 unauthenticated connections per address.
- Switching the leak-guard filter off under a connected tunnel no longer cancels the tunnel. The session is held and traffic stays blocked; the menu says that protection is off and offers **Disconnect** and **Turn On Leak Guard…**.
- Joining and renewing work with a profile that has its own routes: the connection to the enrolment service no longer keeps routes that refer to an emptied address list.
- After an invitation to another server, **Connect** rewrites the VPN profile of the previous server once, keeping the local-network choice, instead of stopping.
- A fleet list tied to a replaced identity is treated as absent, and the new list is written over it.
- The network extension's service name carries the build number, so an update takes effect without restarting the Mac.

### Android

- A network failure never closes the VPN interface. Three missing relay answers, a failed rebuild or an engine error retry with a backoff of at most 60 seconds, and a network change retries at once. Only **Disconnect**, the system withdrawing VPN consent, or the server itself refusing the device ends the tunnel.
- The status says connected only after the relay's authenticated answer. While nothing is confirmed, the screen, the tile and the notification say that there is no connection and that traffic is blocked.
- An invitation link opened from a web page or another app is only shown. The screen names the server and the SHA-256 fingerprint of its CA; nothing is enrolled until you accept, and accepting does not start the VPN.
- With local-network access on, only link-local, unique-local and multicast IPv6 bypass the tunnel. NAT64 (`64:ff9b::/96`) and every other IPv6 range stay inside.
- The update number is 8 (`0.1.0-r8`), so the phone accepts 0.3.52 as an update to 0.3.51.

### Linux client

Over gRPC and MASQUE, the client now passes the end of a stream from the destination to the local program, as WebSocket and TLS already did. Frames on the wire are unchanged; the server needs no update for this.

### Dependencies and build

- `p521` 0.14.1 (RUSTSEC-2026-0662) and `ecdsa` 0.17.1 replace yanked releases. SSH keys use only the ordinary message signer, so no key needs to be replaced.
- Internal path dependencies carry explicit versions, desktop packages are covered by the licence profiles, and browser profile bytes stay exact on Windows checkouts.
- A release check refuses a release in which the one-line installer would miss any file it downloads.

## What the operator changes

A single-server installation keeps working. The new limits apply with their defaults; nothing needs to be configured.

- Update every server, first hops and exits included, to get the login, quota, invitation and first-hop limits.
- If a first hop connects to the exit from another address than the one in the signed list, add it to `first_hop_peers` on the exit. An address listed both as a first hop and as a trusted proxy is refused.
- Update Mac and Android clients for the QUIC, leak-guard and tunnel-hold fixes. The Linux stream-end fix needs no server change.

## Known limits

- On Android and macOS, the tunnel hold and the leak-guard hold keep traffic blocked until you choose **Disconnect** or turn protection back on.
- A rare valid SSH P-256 key, whose private number is one byte shorter than usual (about one key in 512), is refused by `aegis-provision`. Use an Ed25519 key.
- Over gRPC, when the destination closes its side first, the last bytes sent by the client can occasionally be lost. Other carriers are not affected.
- Android in this source keeps the device tunnel. A list of Android applications to leave outside the tunnel is outside this source. Linux (Ubuntu 24.04, Ubuntu 26.04, Debian 13, AlmaLinux 9.8), macOS and Android remain the clients and servers this tree is for.
- Windows is outside this release.
