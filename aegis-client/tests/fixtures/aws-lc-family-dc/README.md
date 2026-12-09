# TEST ONLY: delegated credential fixture

Throwaway ECDSA P-256 keys for one refusal test,
`aegis-client/tests/aws_lc_family_patch/delegated_credential.rs`. They were
generated offline on 2026-11-18 by [generate.sh](generate.sh) with OpenSSL
3.6.3 and are used nowhere else: no server, relay, package or release uses or
trusts them. Do not reuse them, and do not copy real keys here.

| File | Content | SHA-256 |
| --- | --- | --- |
| `leaf-cert.der` | self-signed leaf, CN "TEST ONLY delegated credential leaf", SAN `relay.test`, DelegationUsage | `c7174c83afe8e8b9365d0a54bb70eaeb631a69f270e7272d1d878da276bd3071` |
| `leaf-key.der` | its PKCS#8 private key | `ec25413d1a07daa1648df97a398ef9979ce19049b4eac6285cff0040a1219013` |
| `dc.bin` | RFC 9345 DelegatedCredential signed by the leaf: valid_time 86400, ecdsa_secp256r1_sha256 | `55676b25ff5fa99bdb2c8dbdc976c27903cf748377be5194aac0c272682a27a7` |
| `dc-key.der` | the delegated PKCS#8 private key | `99122c5b7026ccd6c802544cfd3737553047be9e56016762be4731d53cfc9ed4` |

The script checks the DC signature with the leaf public key before it
prints the hashes. Rerunning it draws new keys; commit the four files together
and update this table.
