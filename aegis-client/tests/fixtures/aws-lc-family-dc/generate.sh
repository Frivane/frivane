#!/usr/bin/env bash
# TEST-ONLY delegated credential fixture for
# aegis-client/tests/aws_lc_family_patch/delegated_credential.rs.
#
# Every key written here is a throwaway test key generated on the spot. None
# is used, or may be used, by any real server, relay or release. Rerunning the
# script replaces all four files with new keys; the test reads whatever pair
# is committed, so commit all four together.
#
# Needs only OpenSSL 3 and coreutils; no network, no trust store, no keychain.
# Output: leaf-cert.der, leaf-key.der (PKCS#8), dc.bin (RFC 9345 wire form),
# dc-key.der (PKCS#8). All keys are ECDSA P-256.
set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Leaf: self-signed, digitalSignature, DelegationUsage (1.3.6.1.4.1.44363.44,
# NULL) as RFC 9345 section 4.2 requires of a certificate that signs DCs.
openssl ecparam -name prime256v1 -genkey -noout -out "$work/leaf.pem"
openssl req -new -x509 -key "$work/leaf.pem" -sha256 -days 36500 \
  -subj "/CN=TEST ONLY delegated credential leaf/O=AEGIS test fixture" \
  -addext "subjectAltName=DNS:relay.test" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "1.3.6.1.4.1.44363.44=DER:0500" \
  -outform DER -out leaf-cert.der
openssl pkcs8 -topk8 -nocrypt -in "$work/leaf.pem" -outform DER -out leaf-key.der

# Delegated key and its SubjectPublicKeyInfo.
openssl ecparam -name prime256v1 -genkey -noout -out "$work/dc.pem"
openssl pkcs8 -topk8 -nocrypt -in "$work/dc.pem" -outform DER -out dc-key.der
openssl ec -in "$work/dc.pem" -pubout -outform DER -out "$work/spki.der" 2>/dev/null

be() { # be <bytes> <value>: big-endian integer as raw bytes
  local n="$1" v="$2" i
  for ((i = n - 1; i >= 0; i--)); do
    printf "\\$(printf '%03o' $(((v >> (8 * i)) & 255)))"
  done
}

# Credential: valid_time (1 day after the leaf's notBefore),
# dc_cert_verify_algorithm ecdsa_secp256r1_sha256 (0x0403), u24 SPKI.
spki_len="$(wc -c < "$work/spki.der" | tr -d ' ')"
{
  be 4 86400
  be 2 0x0403
  be 3 "$spki_len"
  cat "$work/spki.der"
} > "$work/credential.bin"

# Signed content (RFC 9345 section 4): 64 spaces, the context string, one
# zero byte, the DER leaf certificate, the Credential, the signature scheme.
{
  printf '%*s' 64 ''
  printf 'TLS, server delegated credentials'
  printf '\000'
  cat leaf-cert.der
  cat "$work/credential.bin"
  be 2 0x0403
} > "$work/signed.bin"
openssl dgst -sha256 -sign "$work/leaf.pem" -out "$work/sig.der" "$work/signed.bin"
sig_len="$(wc -c < "$work/sig.der" | tr -d ' ')"

# DelegatedCredential: Credential, algorithm, u16 signature.
{
  cat "$work/credential.bin"
  be 2 0x0403
  be 2 "$sig_len"
  cat "$work/sig.der"
} > dc.bin

# Self-check: the signature verifies under the leaf's public key.
openssl x509 -inform DER -in leaf-cert.der -pubkey -noout > "$work/leaf-pub.pem"
openssl dgst -sha256 -verify "$work/leaf-pub.pem" -signature "$work/sig.der" "$work/signed.bin"
shasum -a 256 leaf-cert.der leaf-key.der dc.bin dc-key.der
