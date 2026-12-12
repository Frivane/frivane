# Windows client encryption

[English](windows-encryption.md) · [Русский](windows-encryption.ru.md)

Windows uses the shared AEGIS cryptographic core. Support being present in the
build and the mode being enabled in a specific profile are different facts that
are checked separately.

## Traffic

Ordinary transport connections are protected by the outer TLS. When this TLS
terminates at a CDN, the boundary of the outer encryption is at the CDN. The
app's HTTPS stays its own additional protected connection with the site.

`relay.inner_tls` enables a separate TLS 1.3 between the Windows client and the
relay on your VPS, inside gRPC. It protects the destination address and the app
stream from an intermediary that terminates the outer TLS. X25519 and
ChaCha20-Poly1305 or AES-128-GCM are used, with a separate trusted CA and a
device certificate. A wrong certificate does not allow a switch to the old mode.
TCP/UDP are provided by the source contract, not by an accepted Windows
delivery; WebSocket/QUIC are allowed only by their own signed route, not as a
bypass of the inner authentication. The native driver/lifecycle and the exact
artifacts are still needed
(B-04,
B-08). TLS key export and 0-RTT
are disabled.

Your VPS relay is the end party of the inner TLS: it sees the destination and
can see the content of protocols that have no encryption of their own. To
protect the content up to the site, HTTPS or another protected application
protocol is needed. The inner TLS does not hide sizes, timing and the address of
the outer connection.

For production enabling, a compatible relay, a trusted inner CA and an issued
device certificate are needed. The device key is created on the device. Test
certificates must not become production ones. Details of the scheme and the
parameters are in [the description of the inner TLS](../../operations/inner-tls-v1.md).

## Local files

The state cache is encrypted with ChaCha20-Poly1305. For its key, the Windows
Credential Store is supported; the move is done explicitly and checks that there
is no neighboring file copy of the key. The default compatible mode uses a
protected file: a copy of the whole directory with such a key has no extra
protection only because the cache is encrypted.

This cache key storage must not be confused with the device certificate key.
The connection configurations and PEM keys are protected by ACLs and by checks
of the owner, links and directories. Support does not mean that all these files
are automatically encrypted with DPAPI or that the private TLS key is in a TPM.

The signature of a Windows `.exe` confirms the publisher and the integrity of
the delivery; the encryption of network connections works separately.

## Observations on the current Windows test stand

On 18 September 2026, seven client checks of the inner TLS, nine checks of the
cryptographic channel and a native move of a synthetic cache key into the
Windows Credential Store passed, followed by deletion of the test entry.
Records: `target/windows-inner-tls-client.log`,
`target/windows-inner-tls-core.log`, `target/windows-native-keyring.log`.

In addition, 42 cycles of TCP/UDP/DNS through a real Wintun with the inner TLS
and eight artificial relay drops with recovery passed. Details and limits are in
the trial report (archived: `docs/audit/windows-endurance-encryption-2026-09-18.md`).
This is the observation of 18 September. The current client no longer loads
Wintun: the Windows entry goes through the aegis-tun adapter, which was not
present in that run.

These checks do not confirm that the inner TLS is enabled in a user profile or
on a production server pool. Production keys/profiles were not used or changed
in this run.
