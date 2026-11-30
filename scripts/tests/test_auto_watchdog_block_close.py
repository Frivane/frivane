"""Main exit cannot substitute for kernel proof that all descendants are dead."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, MagicMock
import weakref
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))
sys.path.insert(0,str(Path(__file__).resolve().parent))
import aegis_auto_guardian_watchdog as watchdog
from module_scoped_fakes import scoped

class BlockClose(unittest.TestCase):
    def close(self, empties, during_wait=lambda:None):
        clock=[0.0];closed=[];reads=[];events=Mock();kill=Mock();leaf=MagicMock();block=Mock()
        leaf.__truediv__=Mock(side_effect=lambda name:events if name=='cgroup.events' else kill)
        def read():
            self.assertEqual(closed,[],'OFD must remain held until whole-leaf proof or bounded refusal')
            reads.append(clock[0]);return 'populated 0\n'if empties and len(reads)>=3 else 'populated 1\n'
        events.read_text.side_effect=read
        def wait(*,timeout):
            self.assertLessEqual(timeout,2.0);clock[0]+=1.5;during_wait()
        block.wait.side_effect=wait
        # The fakes replace the watchdog's own os/time names, not the shared
        # modules: a close by any other code in the process is not its close.
        with scoped(watchdog,'time',monotonic=lambda:clock[0],
                    sleep=lambda delay:clock.__setitem__(0,clock[0]+delay)), \
             scoped(watchdog,'os',close=closed.append):
            if empties:watchdog._close_fresh_block(block,77,leaf)
            else:
                with self.assertRaisesRegex(watchdog.Refused,'cgroup_populated'):watchdog._close_fresh_block(block,77,leaf)
        self.assertEqual(closed,[77]);kill.write_text.assert_called_once_with('1\n')
        self.assertLessEqual(clock[0],2.0+1e-9);self.assertGreaterEqual(len(reads),3)
        leaf.rmdir.assert_called_once()
    def test_reaped_main_still_waits_for_descendants_with_original_ofd(self):self.close(True)
    def test_populated_descendants_at_original_deadline_never_succeed(self):self.close(False)
    def test_descriptor_released_by_another_owner_is_not_a_watchdog_close(self):
        """Only the watchdog's own closes count, whoever else closes meanwhile.

        An exited multiprocessing child that an earlier test left as garbage
        keeps two pipe ends. Its finalizer closes them through os.close when
        the collector frees it, which can be while the watchdog waits. Here
        the last reference to such an owner is dropped during that wait.
        """
        kept,released=os.pipe();self.addCleanup(os.close,kept);os.set_blocking(kept,False)
        class Owner:pass
        owners=[Owner()];weakref.finalize(owners[0],lambda:os.close(released))
        self.close(True,during_wait=owners.clear)
        self.assertEqual(os.read(kept,1),b'','the other owner really released its pipe end')

if __name__=='__main__':unittest.main()
