"""Full-wide package update on a guest (25 Nov): dpkg's backup hard link.

dpkg links the previous /usr/local/bin/aegis-client to .dpkg-tmp while it still
unpacks the package and renames the new file only later. A monitor assessment
in between saw two links on the installed client and wrote a sticky
foreign-policy drift, so the client could not start and postinst failed.
"""
import contextlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_client_upgrade_handoff as upgrade  # noqa: E402

policy = upgrade.policy
FIELDS = ('st_mode', 'st_uid', 'st_gid', 'st_dev', 'st_ino', 'st_size', 'st_mtime_ns',
          'st_ctime_ns', 'st_nlink')


class BackupLinkHost(upgrade.FakeHost):
    """The client (pid 200) executes a held inode with its real link count."""

    # dpkg takes this step after this many reads of the client inode.
    step = None
    step_after = None
    backup_uid = 0

    def __init__(self, root):
        super().__init__(root)
        self.held = os.open(self.binary, os.O_RDONLY)
        self.exe = root / 'proc/200/exe'

    @property
    def backup(self):
        return self.binary.with_name('aegis-client.dpkg-tmp')

    def link(self):
        os.link(self.binary, self.backup)

    def rename(self):
        """The new file takes the path; the backup keeps the previous inode."""
        incoming = self.binary.with_name('aegis-client.dpkg-new')
        incoming.write_bytes(b'incoming release client')
        incoming.chmod(0o755)
        os.rename(incoming, self.binary)

    def finish(self):
        """The end of the unpack: the previous inode has no name left."""
        self.rename()
        self.backup.unlink()

    def paths(self, value):
        if value == '/usr/local/bin/aegis-client.dpkg-tmp':
            return self.backup
        return super().paths(value)

    @contextlib.contextmanager
    def reader(self, **kwargs):
        real_fstat, real_open = os.fstat, os.open
        client = real_fstat(self.held)
        identity = (client.st_dev, client.st_ino)
        seen = [0]

        def step(value):
            """Take dpkg's step just before this read of the client inode."""
            if (value.st_dev, value.st_ino) == identity:
                if seen[0] == self.step_after:
                    self.step()
                seen[0] += 1

        def row(value, uid=0):
            # Root-owned as on the host, with its real link count.
            return SimpleNamespace(**dict(
                {name: getattr(value, name) for name in FIELDS}, st_uid=uid))

        def read_fd(descriptor):
            step(real_fstat(descriptor))
            return row(real_fstat(descriptor))

        def read_stat(path, *args, **options):
            if path == self.exe:
                return read_fd(self.held)
            step(real_stat(path, *args, **options))
            return row(real_stat(path, *args, **options),
                       self.backup_uid if path == self.backup else 0)

        def opened(path, *args, **options):
            if path == self.exe:
                os.lseek(self.held, 0, os.SEEK_SET)
                return os.dup(self.held)
            return real_open(path, *args, **options)

        def read_lstat(path, *args, **options):
            return read_stat(path, *args, follow_symlinks=False, **options)

        # Path.lstat() reaches os.stat up to Python 3.12 and os.lstat after it.
        real_stat = os.stat
        with super().reader(**kwargs):
            with mock.patch.object(policy.os, 'stat', side_effect=read_stat), \
                 mock.patch.object(policy.os, 'lstat', side_effect=read_lstat), \
                 mock.patch.object(policy.os, 'fstat', side_effect=read_fd), \
                 mock.patch.object(policy.os, 'open', side_effect=opened):
                yield


class BackupLink(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.host = BackupLinkHost(self.root)

    def arm(self):
        upgrade.generated_handoff(self.root)['arm_upgrade_handoff']()

    def refusal(self, **reader):
        with self.host.reader(**reader):
            try:
                return None if policy.capture_tun_owner({'ifindex': 9}) else 'not owner'
            except policy.ForeignPolicyRefused as error:
                return str(error)

    def test_ordinary_single_link_is_admitted(self):
        self.assertIsNone(self.refusal())
        self.assertIsNone(self.refusal(record=True))

    def test_dpkg_backup_link_is_admitted_during_unpack(self):
        self.arm()
        os.link(self.host.binary, self.host.backup)
        self.assertIsNone(self.refusal())
        self.assertIsNone(self.refusal(record=True))

    def test_backup_link_made_during_the_assessment_is_admitted(self):
        self.arm()
        for record in (False, True):
            for after in range(12):
                with self.subTest(record=record, after=after):
                    self.host.step, self.host.step_after = self.host.link, after
                    self.assertIsNone(self.refusal(record=record))
                    self.host.backup.unlink(missing_ok=True)

    def test_rename_or_end_of_the_unpack_during_the_assessment_is_admitted(self):
        for step in ('rename', 'finish'):
            for record in (False, True):
                for after in range(12):
                    with self.subTest(step=step, record=record, after=after):
                        temporary = tempfile.TemporaryDirectory()
                        self.addCleanup(temporary.cleanup)
                        self.root = Path(temporary.name).resolve()
                        self.host = BackupLinkHost(self.root)
                        self.arm()
                        self.host.link()
                        self.host.step = getattr(self.host, step)
                        self.host.step_after = after
                        self.assertIsNone(self.refusal(record=record))

    def test_handoff_admits_the_client_on_both_sides_of_the_rename(self):
        self.arm()
        os.link(self.host.binary, self.host.backup)
        self.assertIsNone(self.refusal())
        self.host.rename()
        self.assertIsNone(self.refusal())
        self.host.backup.unlink()
        self.assertIsNone(self.refusal())

    def test_backup_link_outside_a_live_window_is_refused(self):
        with self.subTest('no record'):
            os.link(self.host.binary, self.host.backup)
            self.assertIn('executable untrusted', self.refusal())
            self.assertIn('executable untrusted', self.refusal(record=True))
            self.host.backup.unlink()
        self.arm()
        os.link(self.host.binary, self.host.backup)
        late = upgrade.NOW + policy.RESTART_HANDOFF_WINDOW_NS + 1
        with self.subTest('the dpkg frontend still holds its lock'):
            self.assertIsNone(self.refusal(now=late))
        self.host.locks()
        with self.subTest('only the 90 s record of the same run'):
            self.assertIsNone(self.refusal())
        with self.subTest('the dpkg run has ended'):
            self.assertIn('executable untrusted', self.refusal(now=late))
            self.assertIn('executable untrusted', self.refusal(now=late, record=True))
        with self.subTest('another boot'):
            self.host.boot.write_text('99999999-2222-3333-4444-555555555555\n')
            self.assertIn('executable untrusted', self.refusal())

    def test_link_made_during_the_assessment_outside_a_window_is_refused(self):
        for record in (False, True):
            taken = 0
            for after in range(12):
                with self.subTest(record=record, after=after):
                    self.host.step, self.host.step_after = self.host.link, after
                    refused = self.refusal(record=record)
                    # Every link made before the last read of the client is refused.
                    if self.host.backup.exists():
                        taken += 1
                        self.assertIsNotNone(refused)
                        self.host.backup.unlink()
            self.assertGreater(taken, 2)

    def test_refusal_is_repeated_only_inside_a_live_window(self):
        refuse = mock.Mock(side_effect=policy.ForeignPolicyRefused('refused'))
        with mock.patch.object(policy, '_capture_tun_owner', refuse):
            self.assertEqual(self.refusal(), 'refused')
            self.assertEqual(refuse.call_count, 1)
            self.arm()
            self.assertEqual(self.refusal(), 'refused')
            self.assertEqual(refuse.call_count, 4)
            refuse.side_effect = None
            refuse.return_value = False
            self.assertEqual(self.refusal(), 'not owner')
            self.assertEqual(refuse.call_count, 5)

    def test_window_naming_another_inode_does_not_admit_the_link(self):
        self.arm()
        for path in (self.host.handoff, self.host.upgrade):
            row = json.loads(path.read_bytes())
            row['previous_ino'] += 1
            path.write_text(json.dumps(row))
        os.link(self.host.binary, self.host.backup)
        self.assertIn('executable untrusted', self.refusal())
        self.assertIn('executable untrusted', self.refusal(record=True))

    def test_foreign_owned_backup_is_refused(self):
        self.arm()
        os.link(self.host.binary, self.host.backup)
        self.host.backup_uid = 1000
        self.assertIn('executable untrusted', self.refusal())

    def test_any_other_second_link_is_refused(self):
        self.arm()
        other = self.host.binary.with_name('other-name')
        os.link(self.host.binary, other)
        self.assertIn('executable untrusted', self.refusal())
        self.assertIn('executable untrusted', self.refusal(record=True))
        other.unlink()
        os.link(self.host.binary, self.host.backup)
        os.link(self.host.binary, other)
        self.assertIn('executable untrusted', self.refusal())
        self.assertIn('executable untrusted', self.refusal(record=True))
        self.host.backup.unlink()
        self.host.backup.write_bytes(b'another inode')
        self.assertIn('executable untrusted', self.refusal())
        self.assertIn('executable untrusted', self.refusal(record=True))

    def test_second_link_on_the_incoming_client_is_refused(self):
        self.arm()
        self.host.link()
        self.host.rename()
        self.assertIsNone(self.refusal())
        os.link(self.host.binary, self.host.binary.with_name('other-name'))
        self.assertIn('executable untrusted', self.refusal())

    def test_backup_link_does_not_admit_another_holder_or_a_writable_client(self):
        self.arm()
        os.link(self.host.binary, self.host.backup)
        intruder = self.root / 'intruder'
        intruder.write_bytes(b'foreign')
        intruder.chmod(0o755)
        self.host.exit(200)
        self.host.process(201, intruder, starttime=43)
        self.assertIsNotNone(self.refusal())
        self.assertIsNotNone(self.refusal(record=True))
        self.host.binary.chmod(0o775)
        self.assertIn('executable untrusted', self.refusal())


if __name__ == '__main__':
    unittest.main()
