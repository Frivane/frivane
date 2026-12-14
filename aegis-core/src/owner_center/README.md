# aegis-core/src/owner_center

One owner key and one device center for all of the owner's servers.

## Contract

The owner key is an Ed25519 + ML-DSA-65 pair; the group id is the SHA-256 of
both public halves. A new center exists only in memory until a password backup
of the same key has been written and verified by decryption: `CenterDraft::commit`
requires the `VerifiedBackup` that only that check produces. Losing the key
without a backup loses the group; every device then needs a new invitation.

Backups use Argon2id (new files: 256 MiB, t = 3, p = 1; files below 64 MiB or
t = 2, or above the upper bounds, are refused before derivation) and
XChaCha20-Poly1305 with the whole header as associated data. A trailing SHA-256
only separates a damaged file from a wrong password. Passwords are normalized
to Unicode NFC before the length check and before Argon2id, so the same password
typed on another system or keyboard layout opens the backup. They have at least
12 characters after normalization and are never printed.

Stores only add: a different stored record for the group is `Exists`, never
replaced. On macOS `ThisDeviceKeychain` writes to the data-protection keychain
with `kSecAttrSynchronizable = false` and `WhenUnlockedThisDeviceOnly`, reads the
attributes back, and refuses rather than falling back to a file. The
data-protection keychain only works in a signed Mac program that carries a
keychain access group (`keychain-access-groups`). That changes the approved
entitlements and provisioning profile and belongs to stage 5. Without the
entitlement the write is refused with `keychain_this_device_unavailable`
(`errSecMissingEntitlement`, -34018), as the live test on mac-builder showed. The
private-file store is protected by permissions only. The device-list lifetime is
a group parameter from 1 to 30 days (default 30).

Signed device lists, server exchange, failover and the window are later stages;
see [the decision](../../../docs/architecture/server-center-adr.ru.md).

## Key files

- [mod.rs](mod.rs)
- [center.rs](center.rs)
- [backup.rs](backup.rs)
- [key.rs](key.rs)
- [keychain_macos.rs](keychain_macos.rs)

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-core --lib owner_center
```

The keychain tests build only on macOS; the live keychain round trip runs only
with `AEGIS_OWNER_KEYCHAIN_LIVE_TEST=1` in a build entitled to the
data-protection keychain.

[Repository overview](../../../README.md) · [Parent directory](../README.md)
