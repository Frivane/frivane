"""Synthetic stand configuration for offline unit tests, never for operators."""
import os
import hashlib
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest import mock


VALUES = {
    'AEGIS_STAND_HOME': '/var/tmp/aegis-stand-home',
    'AEGIS_OWNER_HOME': '/var/tmp/aegis-owner-home',
    'AEGIS_STAND_HOST': '192.0.2.134',
    'AEGIS_RELAY_HOST': '198.51.100.47',
    'AEGIS_SSH_IDENTITY': '/var/tmp/aegis-fixture-identity',
    'AEGIS_SSH_CONFIG': '/var/tmp/aegis-fixture-ssh-config',
    # Separate key for the infra-6 archive host; never the stand identity.
    'AEGIS_FLEET_INFRA_6_SSH_IDENTITY': '/var/tmp/aegis-fixture-infra-6-identity',
}


def require_history(root, *commits):
    """Do not mistake a history-free archive's missing objects for a code defect.

    No assertion is bypassed in a complete checkout. These cases remain
    explicitly NOT RUN in source-only copies and shallow CI checkouts.
    """
    for commit in commits:
        result = subprocess.run(['git', '-C', str(root), 'cat-file', '-e',
                                 commit + '^{commit}'], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=False, timeout=10)
        if result.returncode:
            raise unittest.SkipTest('requires historical Git objects; unavailable in source-only copy')


def install(namespace, *, route_files=False, extra=None):
    """Configure imports and per-module execution without leaking to other suites.

    The caller stops the returned import patch before unittest.main(). Existing
    module setup/teardown hooks are preserved and execute inside the fixture.
    """
    values = dict(VALUES)
    values.update(extra or {})
    resource = None
    if route_files or extra:
        resource = tempfile.TemporaryDirectory(prefix='aegis-synthetic-route-')
        root = Path(resource.name)
        if route_files:
            identity = root / 'identity'
            identity.write_text('synthetic fixture; not a usable SSH key\n')
            identity.chmod(0o600)
            values['AEGIS_SSH_IDENTITY'] = str(identity)
        known = root / 'known_hosts'
        known.write_text('192.0.2.134 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n')
        known.chmod(0o644)
        values.update({'AEGIS_STAND_KNOWN_HOSTS': str(known),
                       'AEGIS_STAND_KNOWN_HOSTS_SHA256': hashlib.sha256(known.read_bytes()).hexdigest()})
    # Synthetic host keys are test resources, never operator defaults. This
    # also lets route tests replace them with their own hostile/mutated files.
    for name, host in (extra or {}).items():
        if not name.endswith('_HOST'):
            continue
        if resource is None:
            resource = tempfile.TemporaryDirectory(prefix='aegis-synthetic-route-')
        known = Path(resource.name) / (name + '.known_hosts')
        known.write_text(host + ' ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n')
        known.chmod(0o644)
        prefix = name[:-5]
        values.update({prefix + '_KNOWN_HOSTS': str(known),
                       prefix + '_KNOWN_HOSTS_SHA256': hashlib.sha256(known.read_bytes()).hexdigest(),
                       prefix + '_KNOWN_HOSTS_BYTES': str(known.stat().st_size)})
    imported = mock.patch.dict(os.environ, values)
    imported.start()
    runtime = mock.patch.dict(os.environ, values)
    namespace['_fleet_original_setup'] = namespace.get('setUpModule')
    namespace['_fleet_original_teardown'] = namespace.get('tearDownModule')
    def setup():
        runtime.start()
        hook = namespace.get('_fleet_original_setup')
        if hook:
            hook()
    def teardown():
        try:
            hook = namespace.get('_fleet_original_teardown')
            if hook:
                hook()
        finally:
            runtime.stop()
            if resource is not None:
                resource.cleanup()
    namespace['setUpModule'] = setup
    namespace['tearDownModule'] = teardown
    return imported
