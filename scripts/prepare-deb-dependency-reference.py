#!/usr/bin/env python3
"""Export installed Debian runtime libraries/symbols for an offline RPM-host build."""
import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import deb_dependency_reference as reference  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', required=True, choices=reference.TRIPLETS)
    parser.add_argument('--output', required=True, type=Path, help='fresh, non-existent directory')
    args = parser.parse_args()
    try:
        reference.create(args.output, args.arch)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, 'DEB dependency reference failed: ' + str(error) + '\n')
    print('Prepared Debian dependency reference for ' + args.arch)


if __name__ == '__main__':
    main()
