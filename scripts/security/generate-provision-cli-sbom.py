#!/usr/bin/env python3
"""CDX, SPDX and binding for one ready aegis-provision executable.

  python3 -I -B scripts/security/generate-provision-cli-sbom.py \\
      --binary /path/aegis-provision --target x86_64-unknown-linux-gnu \\
      --source-root /path/clean-tree --source-commit H --output /path/new-dir

The source tree must be clean at H. Cargo.lock in that commit is the lock
recorded in binding.json. A symlink, a non-executable, or a lock that differs
from H refuses before an SBOM is written.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_sbom_facts as facts
import bound_binary_sbom as binary


SPEC = {
    'kind': 'provision-cli', 'binary_name': 'aegis-provision', 'package': 'aegis-provision',
    'manifest': 'aegis-provision/Cargo.toml', 'features': None,
    'locks': ('Cargo.lock',), 'formats': ('elf', 'macho'), 'targets': None,
    'tool': 'generate-provision-cli-sbom.py',
    'limitations': (
        'The crate graph is the cargo-cyclonedx 0.5.9 model for this package and target. '
        'It does not prove a rebuild reproduces the file.',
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
    print('PASS: two matching CycloneDX and SPDX files bound to the provision CLI')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
