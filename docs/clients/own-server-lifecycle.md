# Own server: device revocation and certificate lifetime

[English](own-server-lifecycle.md) · [Русский](own-server-lifecycle.ru.md)

> Former entry point; the technical reference is kept. Current path:
> [server](../users/server-guide.en.md) → [client](../users/client-guide.en.md).

These are the commands of the new signed AEGISOWN1 package and `aegis-provision`.
The compiled roster already contains one release key with SHA-256
`1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa`.
Check each specific package with the standard `release-gate`; a pass does not
replace acceptance of the installed build. Details:
key and build floor.
Update an old server that has no `own-server` subcommand first, with a normal
signed package. These actions need no download of an unsigned helper and no new
Python step. G-06/G-07/G-08 are not affected by this change.

## Revoke a lost device or cancel an invitation

First open the list (same SSH/auth/pin flags as for status):

```sh
aegis-provision devices --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key
sudo /opt/aegis-own/bin/aegis-server own-server devices
```

The list contains the ID, name, pending/revoked state, the expiry of the current
device certificate, and the available first-issue/renewal dates from verified
receipts and their saved owner-summary. Before the normal pruning of an expired
receipt, its first and last dates are saved atomically in
`registry.json.owner-history.json`; if that fails, the receipt is not deleted
and no new issuance journal is created yet. This is metadata, not a second
source of permissions: it never allows enrollment, renewal or a session.
The dates are the signed certificate not_before (UTC epoch), not a log of
sign-ins or activity. History from before this mechanism may be incomplete:
old records that were already deleted cannot be restored, so unknown dates and
names are null/"—" and `history_complete=false`.
Tokens, their hashes, CSR/PEM, keys and device addresses are not included in
the list.

With `aegis-provision install`/`invite` you can pass `--device-name 'Phone'`;
the name is confirmed through Rust before the invitation is issued to the
client. If the server has already committed the installation but the name could
not be saved, the result is `commit_applied`, not a rollback of the
installation: repeat the reuse explicitly or use `name-device`.
An existing device can be named or renamed:

```sh
aegis-provision name-device --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key \
  --device-id phone_lost --name 'Lost phone'
```

The name is only an owner annotation. It never grants access and does not
replace the ID.
On Mac: **Own Server → Devices and certificates…**, then SSH access again; you
can list devices, view certificates, name a device and revoke it by typing the
ID again. The invitation name is asked for before the install/invitation. In
the Windows tray: in the **Own Server** form, the buttons **Devices**,
**Certificates**, **Name device**, **Revoke device…**; revocation needs a
separate confirmation button with the exact ID. Passwords are entered again
for every action. Windows CLI: `aegis-winctl own-server manage` with
`--action devices|status|name-device|revoke-device`, and for revocation also
`--device-id ID --confirm-revoke`; the SSH options are the same as for
own-server install.

Give the **identifier** issued at invitation/enrollment. Allowed: 1–64 ASCII
letters/digits/`-`/`_`. Revocation is permanent for this ID: an old invitation,
CSR or saved response does not bring access back. For a new record after a
deliberate repeated enrollment, use a different device ID.

On the VPS, as the owner/root:

```sh
sudo /opt/aegis-own/bin/aegis-server own-server revoke-device --device-id phone_lost
```

From the owner's client machine:

```sh
aegis-provision revoke-device --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key \
  --password-file /private/sudo-password --device-id phone_lost
```

`--password-file` is needed only for password login or a sudo that requires a
password. Without it, key login uses sudo -n. For SSH root, sudo is not called.
You can use a saved known pin through `--state-dir`; a new unknown host key is
not accepted automatically for lifecycle commands.
The password, key and invitation are not passed inline and are not printed from
remote stderr.

The server command uses the existing atomic inspect→selected CAS cancellation:
it cancels an unused invitation, revokes the published fingerprint, and keeps a
permanent tombstone and the generation/floor. Another party's pending issuance
or a changed selection causes a refusal, which is not retried automatically.

Live TCP/UDP sessions use dynamic registry leases. Their software safety bound
is 3 s freshness, 100 ms lease checks and 500 ms cleanup; the regression guard
is 5 s while the runtime makes progress. This is not a hard-real-time guarantee
for a hung kernel. JSON `live_sessions_confirmed=false` honestly means that no
ACK was received from the specific live process. A durable revoke result is not
presented as an observed closure on the VPS.
If SSH breaks, the outcome may already be committed; do not run workaround
scripts or a new registry init. Check the state as the owner, or with a repeated
explicit request for the same ID; permanent cancellation is idempotent.

## Check certificates

```sh
sudo /opt/aegis-own/bin/aegis-server own-server status
aegis-provision status --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key
```

Status is read-only. It shows the CA/relay/enrollment roles, UTC epochs,
seconds_left and the warning state; it does not show private keys, PEM bodies
or SSH credentials.
Policy v2: for a CA, expiring ≤180 days, critical ≤120; for a leaf, the smaller
of 20% of the lifetime and 30 days, critical is the smaller of 10% and 14 days.
The renewal period is two thirds of the certificate lifetime. A normal binary
update does not replace the CA. If the format or reading is wrong, status
refuses instead of reporting healthy.

If a certificate has already expired, do not disable TLS checks and do not set
the clock back. The entry point for recovery is a verified SSH host key or the
VPS console. The safe order of overlapping the old and new CA, recovery, and the
assessment of a separate implementation:
[rotation design](../design/own-server-cert-rotation.md). Automatic CA rotation
is not enabled; renewal of the shared server leaf is already done by the Rust
timer `aegis-own-leaf-renewal.timer` (details in the new instructions). GUI
bindings are prepared in source; native installed/UI acceptance is a separate
check. There is no new network admin API.
