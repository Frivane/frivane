"""Inert shell I/O observation, not a general host filesystem sandbox.

All tested literal mutable absolute roots are redirected to a virtual host
tree outside the program's working directory; TMPDIR/HOME live there too.
Snapshot the entire observed tree, not just the work directory or a sentinel.
An empty FIFO records blocking opens of the invitation, including shell input
redirections; its peer sends no credential. Reads remain observable even when
the shell ignores their exit status. Computed/encoded path escapes, nonblocking
opens and arbitrary hostile programs need installed syscall/sandbox tracing;
these fixtures do not claim that qualification or write to real /tmp targets.
"""
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import threading


def snapshot(root):
    result = {}
    for path in [root, *sorted(root.rglob('*'))]:
        item = path.lstat()
        value = (item.st_mode, item.st_ino, item.st_nlink, item.st_size,
                 item.st_mtime_ns, item.st_ctime_ns)
        if stat.S_ISREG(item.st_mode):
            value += (hashlib.sha256(path.read_bytes()).hexdigest(),)
        elif stat.S_ISLNK(item.st_mode):
            value += (os.readlink(path),)
        result[str(path.relative_to(root))] = value
    return result


def virtualize(source, root):
    # Single-pass rewriting cannot recursively rewrite the observer's own path.
    pattern = r'/(?:(?:private/)?tmp|var|etc|run|root|home|boot|opt|usr|bin|sbin|Users|fixture)(?=[/\s"\x27}$]|$)'
    return re.sub(pattern, lambda m: str(root / 'host') + m[0], source)


class InvitationTrap:
    def __init__(self, path):
        self.path = path
        os.mkfifo(path, 0o600)
        self.opened = threading.Event()
        self.stop = threading.Event()
        self.failure = None
        self.thread = threading.Thread(target=self.peer, daemon=True)

    def peer(self):
        while not self.stop.is_set():
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as error:
                if error.errno != errno.ENXIO:
                    self.failure = type(error).__name__
                    return
            else:
                self.opened.set()
                os.close(fd)  # No data, token, key or invitation body.
                return
            self.stop.wait(0.002)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise AssertionError('invitation observation thread did not stop')
        if self.failure:
            raise AssertionError('invitation observation failed: ' + self.failure)


def run_observed(test, root, source, *, arguments=(), env=None):
    """Run only controlled fixture shell code, never the real host assessment."""
    for name in ('host/tmp', 'host/var', 'host/etc', 'host/run', 'host/root',
                 'host/home', 'host/boot', 'host/opt', 'host/usr/local', 'host/bin',
                 'host/sbin', 'host/Users', 'host/fixture', 'work', 'release'):
        (root / name).mkdir(parents=True, exist_ok=True)
    # Source-layout CLI must reject before Cargo. No compiler is ever used.
    (root / 'release/aegis-client').mkdir(exist_ok=True)
    (root / 'release/aegis-server').mkdir(exist_ok=True)
    (root / 'release/Cargo.toml').write_text('# inert source marker\n')
    script = root / 'release/install.sh'
    script.write_text(virtualize(source, root))
    invitation = root / 'host/root/invitation-probe'
    with InvitationTrap(invitation) as trap:
        # Do not inherit startup scripts, exported Bash functions or credentials.
        environment = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': 'C',
                       'LC_ALL': 'C', **(env or {}), 'FIXTURE_INVITATION': str(invitation),
                       'HOME': str(root / 'host/home'), 'TMPDIR': str(root / 'host/tmp')}
        argv = [str(invitation) if arg == '<invitation-probe>' else arg for arg in arguments]
        before = snapshot(root)
        result = subprocess.run(['bash', str(script), *argv], cwd=root / 'work',
                                env=environment, capture_output=True, text=True, timeout=15)
        after = snapshot(root)
        changed = sorted(path for path in before.keys() | after.keys()
                         if before.get(path) != after.get(path))
        test.assertFalse(changed, 'assessment changed the observed host tree: ' + ','.join(changed))
        test.assertFalse(trap.opened.is_set(), 'assessment opened the invitation probe')
    return result
