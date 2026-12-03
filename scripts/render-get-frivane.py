#!/usr/bin/env python3
"""Build-only renderer: share the existing bootstrap signature gate, no fork."""
import argparse
import base64
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SPKI_SHA256 = '79f6f90f1b5a712c155b725842db75f114a417940974727765750489a4196eb4'


def render():
    source = (ROOT / 'bootstrap-install.sh').read_text()
    public = (ROOT / 'scripts/release-ed25519-public.pem').read_text().strip()
    anchor = re.search(r'AEGIS_MANIFEST_PINNED_PUBKEY="(.*?)"', source, re.S)[1]
    if public != anchor:
        raise SystemExit('bootstrap and release public key differ')
    der = base64.b64decode(''.join(public.splitlines()[1:-1]), validate=True)
    if hashlib.sha256(der).hexdigest() != SPKI_SHA256:
        raise SystemExit('release public key differs from reviewed SPKI SHA-256')
    function = re.search(r'^verify_manifest_signature\(\) \{\n.*?^\}$', source, re.M | re.S)[0]
    # Reuse its exact OpenSSL verification/cleanup block. The operator-key
    # override branch is deliberately absent from this pinned public loader.
    start = function.index('  local rc=0\n')
    gate = ('verify_manifest_signature() {\n'
            '  local manifest_path="$1" sig_path="$2" pubkey_file\n'
            '  pubkey_file="$(mktemp "${manifest_path}.pub.XXXXXXXX")" || return 1\n'
            '  printf \'%s\\n\' "${AEGIS_MANIFEST_PINNED_PUBKEY}" > "${pubkey_file}"\n'
            + function[start:])
    template = (ROOT / 'scripts/lib/get-frivane.sh.in').read_text()
    return (template.replace('@PUBLIC_KEY@', public)
            .replace('@SPKI_SHA256@', SPKI_SHA256).replace('@SIGNATURE_GATE@', gate))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    target = ROOT / 'get-frivane.sh'
    expected = render()
    if args.check:
        if not target.exists() or target.read_text() != expected:
            raise SystemExit('get-frivane.sh is stale; run scripts/render-get-frivane.py')
    else:
        target.write_text(expected)
        target.chmod(0o755)


if __name__ == '__main__':
    main()
