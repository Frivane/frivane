#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
README="${ROOT}/README.md"
LIMITS="${ROOT}/docs/architecture/profile-limits.md"
ROADMAP="${ROOT}/docs/GENEVA-ROADMAP.md"
DOC_MAP="${ROOT}/docs/DOCUMENTATION-MAP.md"

require() {
  local needle="$1"
  local file="$2"
  if ! grep -Fq -- "${needle}" "${file}"; then
    echo "missing current documentation contract in ${file}: ${needle}" >&2
    exit 1
  fi
}

reject() {
  local needle="$1"
  local file="$2"
  if grep -Fq -- "${needle}" "${file}"; then
    echo "stale or unsafe documentation contract in ${file}: ${needle}" >&2
    exit 1
  fi
}

# Preserve product/privacy boundaries while keeping dated evidence out of the
# entry-point narrative. A CI PASS is not a release or installed-client PASS.
require 'Release and source acceptance are tracked per exact commit and package.' "${LIMITS}"
# Stable release is not declared, and every open prerequisite is still named.
require 'There is no stable release. A stable release still needs tests of exact installed' "${LIMITS}"
require 'clients, independent capture, acceptance on target networks and in day-long runs,' "${LIMITS}"
require 'independent review and release approval.' "${LIMITS}"
require 'There is no stable release and no release date.' "${README}"
require 'a passing CI run or an earlier measurement does not approve the current source.' "${README}"
require 'A stable release still needs exact installed clients, independent capture, acceptance on target networks and in day-long runs, independent review and release approval.' "${README}"
# An earlier measurement is not acceptance of this source.
require 'A result recorded for an earlier build' "${LIMITS}"
require 'is not acceptance of the current source.' "${LIMITS}"
# Windows stays outside the first release and its packages stay unsigned inputs.
require '| Windows x64 | Deferred until after the first release.' "${LIMITS}"
require 'an unsigned kit is a development input, not a release' "${LIMITS}"
require '| Windows client | Source for the tunnel, traffic filter and service; no signed driver | Deferred | After the first release |' "${README}"
require 'source, outside current installed-release acceptance.' "${LIMITS}"
require 'cloud-provider ephemeral ingress are not connected.' "${LIMITS}"
require 'Geneva is **not enabled by default** in the full-wide path.' "${LIMITS}"
require 'Direct Geneva reveals the destination IP to the access network.' "${LIMITS}"
require 'an ambiguous post-send failure blocks without replay.' "${LIMITS}"
require 'the complete device guard and' "${LIMITS}"
require 'recovery sidecar, and a bounded lease that the client renews by an orderly' "${LIMITS}"
require 'real external DPI are not measured.' "${LIMITS}"
require 'only after a pre-authentication block signal there; UDP and QUIC never use it,' "${LIMITS}"
require 'and IPv6 relays are refused. Installed lifecycle, independent physical capture' "${LIMITS}"
require 'Preview (`supported_preview`)' "${LIMITS}"
require 'Experimental (`guarded_unstable`)' "${LIMITS}"
require 'source client enforces RFC 9849 ECH from an explicitly pinned, authenticated' "${LIMITS}"
require 'ECHConfigList in both rustls TCP and QUIC/MASQUE TLS crypto. Required ECH must be' "${LIMITS}"
require 'accepted before application credentials are sent. Controlled in-memory QUIC' "${LIMITS}"
require 'handshake tests cover acceptance and refusal; authenticated HTTPS/SVCB discovery,' "${LIMITS}"
require 'deployed MASQUE wire evidence and target-network acceptance remain open.' "${LIMITS}"
require '<img src="assets/branding/frivane-mark.png" alt="Frivane" width="220">' "${README}"
# First-release platforms: planned, without an acceptance claim.
require '| Linux | First-release plan: Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8.' "${LIMITS}"
require '| macOS | First-release plan |' "${LIMITS}"
require '| Android | First-release plan. In real use on phones; formal acceptance of an exact build remains open |' "${LIMITS}"
require '| macOS client | Menu app, packet tunnel, **Own Server…** window | Acceptance of one exact notarized build, including long runs | First release |' "${README}"
require 'In real use on phones. Developed on a separate branch, so the app is not in this tree.' "${README}"
require 'Formal acceptance of an exact build: device, wire and signing checks' "${README}"
require '"Available today" means implemented in this source tree and covered by its tests' "${README}"
require 'It does not mean a signed release or a result on your network.' "${README}"
require 'Production Authenticode signing is not yet provisioned.' "${LIMITS}"
require '| Owned HTTPS bridge | Opt-in source implementation:' "${LIMITS}"
require 'preserving inner device mTLS and separate enrollment; no Cloudflare dependency, installed and target-network acceptance open' "${LIMITS}"
require 'server packages signed by a trusted release key' "${README}"
require 'The compiled roster contains one release public key.' "${README}"
# Server operating systems live in one place among the entry documents.
SELFHOSTED="${ROOT}/docs/users/self-hosted.md"
require '### What to prepare' "${SELFHOSTED}"
require 'The installer source recognizes Ubuntu 22.04/24.04' "${SELFHOSTED}"
require 'The enrollment authority listens on `127.0.0.1:9445`. Do not open port 9445.' "${SELFHOSTED}"
require 'docs/users/self-hosted.md#what-to-prepare' "${README}"
require '../users/self-hosted.md#what-to-prepare' "${LIMITS}"
for entry in "${README}" "${LIMITS}"; do
  reject 'Ubuntu 22.04' "${entry}"
  reject 'Debian 12' "${entry}"
  reject 'does not accept Ubuntu' "${entry}"
done
# Privacy limits that a reader must meet on the first page.
require '**and the content of any application that does not use its own end-to-end encryption**' "${README}"
require 'Direct mode adds no encryption and shows the destination to the access network.' "${README}"
require 'AEGIS is not an anonymity system.' "${README}"
require 'AEGIS does not claim that a whole session looks like a browser.' "${README}"
require '| Independent security audit | None |' "${README}"
require 'It does not identify who sent a reset.' "${README}"
require 'it cannot change keys, certificates or trust.' "${README}"
require 'cargo build --locked -p aegis-client -p aegis-server --bins' "${README}"
require 'docs/architecture/profile-limits.md' "${README}"
require 'docs/PROJECT-MAP.md' "${README}"
require 'docs/transports/README.md' "${README}"
require 'CHANGELOG.md' "${README}"
# First-page wording that the source does not support.
reject 'signed profile' "${README}"
reject 'signed carrier program' "${ROOT}/docs/transports/README.md"
reject 'signed profile' "${ROOT}/docs/transports/README.md"
reject 'lets a device reach its relay on a network that restricts UDP' "${README}"
reject 'Encryption protects the session contents' "${README}"
reject '<details>' "${README}"
reject 'r162 remains unchanged because native IPv6 fails its preflight.' "${README}"
reject 'macOS, Windows, and Android code or historical artifacts are outside this' "${README}"

require 'Typed planning terminals hand off to a runtime-ready relay in `Auto` mode' "${ROADMAP}"
require 'No native passthrough is permitted' "${ROADMAP}"
require 'full-wide-hybrid-geneva' "${ROADMAP}"
require 'If the baseline is not actually blocked' "${ROADMAP}"

require '| 1 | Current code and tests |' "${DOC_MAP}"
require 'No nested README may claim the repository-wide release verdict' "${DOC_MAP}"

reject 'Production default stays TPROXY' "${README}"
reject '`v0.3.50-rc.5` is a controlled Linux x86_64 beta' "${README}"
reject '`v0.3.50-rc.6` is a controlled Linux x86_64 beta' "${README}"
reject '`v0.3.50-rc.7` is a controlled Linux beta' "${README}"
reject '`v0.3.50-rc.9` is a controlled Linux beta that' "${README}"
reject '`v0.3.50-rc.10` is the signed Linux candidate' "${README}"
reject 'Unreleased RC11 source status' "${README}"
reject 'pending RC12 change' "${README}"
reject '`v0.3.50-rc.12` is the latest signed prerelease' "${README}"
reject '`v0.3.50-rc.15` is the latest signed prerelease' "${README}"
reject '`v0.3.50-rc.16` is the latest signed prerelease' "${README}"
reject '`v0.3.50-rc.17` is the latest signed prerelease' "${README}"
reject 'signed RC7 local live canary failed while receiving its CONNECT-UDP response' "${README}"
reject 'transparent raw UDP DNS fails on both old and exact clients' "${README}"
reject 'TUN+smoltcp IPv6 is a controlled lab path' "${README}"
reject 'docs/STATUS.md' "${README}"
reject 'storage.yandexcloud.net' "${README}"
reject 'aegis-release-ru' "${README}"
reject '-----BEGIN PRIVATE KEY-----' "${README}"
reject '-----BEGIN OPENSSH PRIVATE KEY-----' "${README}"
reject '-----BEGIN RSA PRIVATE KEY-----' "${README}"
reject 'AEGIS_BOOTSTRAP' "${README}"
reject 'curl -fL' "${README}"
reject '--manifest-url' "${README}"
reject '--bundle-url' "${README}"
reject '--udp-carry' "${README}"
reject '--masque-server' "${README}"
reject '--masque-ca' "${README}"
reject 'FRESH_ONE_TIME_BUNDLE_URL' "${README}"
reject 'negotiation is not implemented by the current audit patch' "${README}"
reject 'docs/CURRENT-CAPABILITIES.md' "${DOC_MAP}"
reject '08-active-roadmap.md' "${DOC_MAP}"

# A URL must not carry embedded user/password material.
if grep -Eq 'https?://[^/[:space:]]+:[^/[:space:]]+@' "${README}"; then
  echo 'unsafe README contract: credential-bearing URL found' >&2
  exit 1
fi

if grep -Eq '[[:xdigit:]]{64}' "${README}"; then
  echo 'unsafe public README contract: pinned 64-hex digest found' >&2
  exit 1
fi

echo 'PASS: root README is current and contains no operator install material'
