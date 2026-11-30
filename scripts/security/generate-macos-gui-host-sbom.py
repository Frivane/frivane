#!/usr/bin/env python3
"""CDX, SPDX and binding for one ready Mac GUI host (aegis-ne-host).

  python3 -I -B scripts/security/generate-macos-gui-host-sbom.py \\
      --binary /path/aegis-ne-host --target aarch64-apple-darwin \\
      --source-root /path/clean-tree --source-commit H --output /path/new-dir

The host is a Mach-O executable built from tools/macos/aegis-network-extension
with feature apple. binding.json records that tree's Cargo.lock and the
workspace Cargo.lock at the clean commit H.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_sbom_facts as facts
import bound_binary_sbom as binary


SPEC = {
    'kind': 'macos-gui-host', 'binary_name': 'aegis-ne-host',
    'package': 'aegis-network-extension',
    'manifest': 'tools/macos/aegis-network-extension/Cargo.toml', 'features': 'apple',
    'locks': ('Cargo.lock', 'tools/macos/aegis-network-extension/Cargo.lock'),
    'formats': ('macho',),
    'targets': ('aarch64-apple-darwin', 'x86_64-apple-darwin'),
    'tool': 'generate-macos-gui-host-sbom.py',
    'limitations': (
        'The crate graph is the cargo-cyclonedx 0.5.9 model for feature apple. '
        'It does not prove a rebuild reproduces the host, and it is not the network extension.',
    ),
}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--target', required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        binary.generate(SPEC, args.binary.absolute(), args.target, args.source_root.absolute(),
                        args.source_commit, args.output.absolute())
    except facts.Refusal as error:
        print(error, file=sys.stderr)
        return 2
    print('PASS: two matching CycloneDX and SPDX files bound to the Mac GUI host')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
