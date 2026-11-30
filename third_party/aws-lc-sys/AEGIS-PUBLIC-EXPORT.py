#!/usr/bin/env python3
"""Public export patch: place upstream example home paths under /srv."""
import sys
body = sys.stdin.buffer.read()
for name in (b"Users", b"home"):
    body = body.replace(b"/" + name + b"/", b"/srv/")
sys.stdout.buffer.write(body)
