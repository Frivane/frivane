"""The UFW unit read tolerates one answer taken during a daemon reload."""
from pathlib import Path
import importlib.util
import sys
import unittest
from unittest import mock

LIB = Path(__file__).resolve().parents[1] / 'lib'
sys.path.insert(0, str(LIB))
SPEC = importlib.util.spec_from_file_location(
    'aegis_auto_foreign_policy_ufw_reload', LIB / 'aegis_auto_foreign_policy.py')
p = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(p)
GOOD = 'FragmentPath=/usr/lib/systemd/system/ufw.service\nDropInPaths=\nNeedDaemonReload=no\n'


class UfwUnitReload(unittest.TestCase):
    def read(self, *answers):
        pauses = []
        with mock.patch.object(p, 'run', side_effect=[a.encode() for a in answers]) as run, \
                mock.patch.object(p.time, 'sleep', side_effect=pauses.append):
            props = p.ufw_unit_properties()
        return props, run.call_count, pauses

    def test_a_settled_unit_is_read_once_without_a_pause(self):
        props, reads, pauses = self.read(GOOD)
        self.assertEqual((props['NeedDaemonReload'], reads, pauses), ('no', 1, []))

    def test_each_transient_answer_is_read_again(self):
        for bad in (GOOD.replace('=no', '=yes'), GOOD.replace('FragmentPath=/usr', 'FragmentPath=/x'),
                    GOOD.replace('DropInPaths=', 'DropInPaths=/etc/x.conf'),
                    'FragmentPath=\nDropInPaths=\nNeedDaemonReload=no\n'):
            props, reads, pauses = self.read(bad, GOOD)
            self.assertEqual((props['NeedDaemonReload'], reads, pauses), ('no', 2, [0.2]))

    def test_a_lasting_difference_is_returned_to_the_unchanged_refusal(self):
        stale = GOOD.replace('=no', '=yes')
        props, reads, pauses = self.read(stale, stale, stale)
        self.assertEqual((props['NeedDaemonReload'], reads, pauses), ('yes', 3, [0.2, 0.4]))


if __name__ == '__main__':
    unittest.main()
