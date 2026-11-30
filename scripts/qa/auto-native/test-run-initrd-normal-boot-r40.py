#!/usr/bin/env python3
"""Inert phase ordering, custody and exact reboot-log windows; no VM/SSH."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('third_boot_driver_controls',HERE/'run-initrd-normal-boot-r40.py')
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)


class DriverControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.before='22222222-2222-2222-2222-222222222222';self.after='33333333-3333-3333-3333-333333333333'
        self.binding=dict(run_root=str(self.root),source_sha='a'*40,vm=d.phase.VM,_sha256='b'*64)
        p=self.root/'marker-profile-r21.attest.json';p.write_text('{}\n');p.chmod(0o600)
        self.calls=[];self.stop=mock.Mock(return_value={'inert_stop':True})

    def phase(self,binding,path,name,bound):
        self.calls.append(name)
        record=dict(guest=dict(identity=dict(boot_id=self.after)))
        raw=(json.dumps(record)+'\n').encode();p=d.phase.phase_record(self.root,name);p.write_bytes(raw);p.chmod(0o600)
        return record,d.common.sha(raw)

    def invoke(self,phase=None):
        with mock.patch.object(d.common,'load_binding',return_value=self.binding),mock.patch.object(d,'bound'),\
             mock.patch.object(d.common,'common_running_gates'),\
             mock.patch.object(d.common,'continuing_first_watcher'),\
             mock.patch.object(d.common,'load_record',return_value={'after_boot_id':self.before}),\
             mock.patch.object(d.phase,'marker_identity',return_value=({'boot_id':self.before},{'known_hosts_sha256':'c'*64})),\
             mock.patch.object(d.common,'lima_invariants',return_value={'disk_inode':'inert'}),\
             mock.patch.object(d,'run_phase',side_effect=phase or self.phase),\
             mock.patch.object(d,'log_bytes',return_value=b'{}\n'),\
             mock.patch.object(d,'wait_changed_boot',side_effect=lambda *_a:self.calls.append('reconnect')or self.after),\
             mock.patch.object(d.phase,'verify_phase_chain',return_value=self.after),\
             mock.patch.object(d.common,'signed_stop',self.stop):
            return d.run(self.root/'binding.json')

    def test_prepare_reboot_authenticated_reconnect_attest_order_is_once_only(self):
        r=self.invoke();self.assertEqual(self.calls,['prepare','reboot','reconnect','attest'])
        self.assertEqual(r['after_boot_id'],self.after)
        self.assertTrue(all(r[k]is False for k in('release_acceptance','native39_acceptance','installed_auto_acceptance')))
        self.stop.assert_not_called()
        with self.assertRaisesRegex(RuntimeError,'unique_third_boot_attempt'):
            self.invoke()

    def test_failed_phase_stops_and_never_attests_or_grants_acceptance(self):
        def refused(binding,path,name,bound):
            if name=='reboot':raise RuntimeError('inert reboot refusal')
            return self.phase(binding,path,name,bound)
        with self.assertRaisesRegex(RuntimeError,'inert reboot refusal'):self.invoke(refused)
        self.stop.assert_called_once();self.assertNotIn('attest',self.calls)
        r=json.loads((self.root/(d.NAME+'.json')).read_text());self.assertEqual(r['status'],'refused')

    def test_hostkey_auth_or_unknown_errors_are_never_reconnectable(self):
        for value in(b'REMOTE HOST IDENTIFICATION HAS CHANGED',b'Host key verification failed',b'Permission denied',b'unknown'):
            self.assertFalse(d.reconnectable(value))
        self.assertTrue(d.reconnectable(b'connect: Connection refused'))

    def test_only_exact_loopback_close_is_transient_without_authentication_errors(self):
        close=b'Connection to 127.0.0.1 closed by remote host.\r\n'
        self.assertTrue(d.reconnectable(close))
        self.assertTrue(d.reconnectable(close.replace(b'\r\n',b'\n')))
        for value in(close+b'Permission denied',close+b'Host key verification failed',
                     b'unknown prefix '+close,close.replace(b'127.0.0.1',b'foreign.example'),
                     close.rstrip(b'\r\n')):
            with self.subTest(value=value):self.assertFalse(d.reconnectable(value))

    def test_changed_completed_phase_cannot_be_borrowed(self):
        self.invoke()
        with mock.patch.object(d.common,'lima_invariants',return_value={'disk_inode':'inert'}):
            self.assertEqual(d.load_completed(self.binding,{'after_boot_id':self.before})['after_boot_id'],self.after)
            d.phase.phase_record(self.root,'attest').write_text('{}')
            with self.assertRaisesRegex(RuntimeError,'driver_phase_custody_changed'):
                d.load_completed(self.binding,{'after_boot_id':self.before})


class RebootWindows(unittest.TestCase):
    def setUp(self):
        c=d.common
        prefix=''.join(json.dumps({'msg':v})+'\n'for v in(*c.ESSENTIAL_SATISFIED,c.FINAL_WAITING,c.FINAL_SATISFIED))
        self.proxy='2026/10/30 07:00:00 tcpproxy: for incoming conn 127.0.0.1:6123, error dialing "192.168.5.15:22": connect tcp 192.168.5.15:22: connection was refused\n'
        first=prefix+self.proxy;middle=first+'{}\n';self.raw=middle+self.proxy
        def window(start,end):return dict(prefix_bytes=len(start.encode()),prefix_sha256=c.sha(start.encode()),end_bytes=len(end.encode()),end_sha256=c.sha(end.encode()))
        self.windows=[window(prefix,first),window(middle,self.raw)]

    def test_only_two_ordered_hash_bound_windows_qualify(self):
        self.assertTrue(d.common.in_place_hostagent_quiet(self.raw,'','Running',reboot_windows=self.windows))
        self.assertFalse(d.common.in_place_hostagent_quiet(self.raw,'','Running',reboot_window=self.windows[0]))
        self.assertFalse(d.common.in_place_hostagent_quiet(self.raw,'','Running',reboot_windows=self.windows[::-1]))
        self.assertFalse(d.common.in_place_hostagent_quiet(self.raw,'','Running',reboot_windows=self.windows*2))

    def test_window_digest_or_proxy_destination_change_refuses(self):
        bad=copy.deepcopy(self.windows);bad[1]['prefix_sha256']='0'*64
        self.assertFalse(d.common.in_place_hostagent_quiet(self.raw,'','Running',reboot_windows=bad))
        self.assertFalse(d.common.in_place_hostagent_quiet(self.raw.replace('192.168.5.15','192.168.5.16'),'','Running',reboot_windows=self.windows))


if __name__=='__main__':unittest.main()
