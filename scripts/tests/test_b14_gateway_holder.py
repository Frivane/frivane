"""Negative admission controls for a B-14 assessment sidecar holder."""
import hashlib
import json
from pathlib import Path
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
import aegis_auto_foreign_monitor as monitor
import aegis_gateway_policy_verify as verifier


class Holder(unittest.TestCase):
    def setUp(self):
        self.pid = 4321
        self.rows = [['1:', 'FLOCK', 'ADVISORY', 'WRITE', str(self.pid),
                      '00:00:1', '0', 'EOF']]
        self.unit = 'aegis-auto-gateway-authority.service'
        self.source = Path('/usr/local/lib/aegis/helpers/lib/aegis_gateway_control.py')
        self.unit_path = Path('/etc/systemd/system') / self.unit
        self.state = verifier.gateway.STATE
        self.cfg = {'schema': 1, 'lan': [{'interface': 'eth0',
                    'client_cidrs': ['10.0.0.2/32']}], 'listen_port': 15080,
                    'client_config': '/etc/aegis/client.toml', 'ip_families': ['ipv4'],
                    'config_path': '/etc/aegis/gateway.json', 'status': 'active',
                    'generations': {'eth0': {'ifindex': 27}}}
        sources = (Path(self.cfg['config_path']), Path(self.cfg['client_config']),
                   self.source, self.source.with_name('aegis_gateway_policy_verify.py'),
                   self.source.with_name('aegis_gateway_socket_broker.py'),
                   self.source.with_name('aegis_gateway_egress.py'),
                   self.source.with_name('aegis_gateway_client_sandbox.py'),
                   self.unit_path, Path('/etc/systemd/system/aegis-auto-gateway-apply.service'),
                   Path('/etc/systemd/system/aegis-auto-gateway-optout.service'),
                   Path('/etc/systemd/system/aegis-auto-gateway-boot-fence.service'),
                   Path('/usr/local/bin/aegis-client'))
        digest = hashlib.sha256(b'x').hexdigest()
        self.cfg['source_hashes'] = {str(path): digest for path in sources}
        self.journal = {'schema': 'aegis_b14_transaction_v1', 'boot_id': 'boot',
                        'pid': self.pid, 'start': 99, 'invocation_id': 'a'*32,
                        'controller_sha256': digest, 'unit_sha256': digest,
                        'state_path': str(self.state), 'action': 'serve',
                        'config_path': self.cfg['config_path'],
                        'source_hashes': self.cfg['source_hashes'],
                        'generations': self.cfg['generations']}
        self.facts = {'MainPID': str(self.pid), 'ControlPID': '0',
                      'ActiveState': 'active', 'InvocationID': 'a'*32,
                      'ControlGroup': '/system.slice/'+self.unit}
        self.alive = True
        self.current_sources = self.cfg['source_hashes']
        self.closing_valid = True

    def exercise(self, rows=None):
        def read_text(path, *args, **kwargs):
            name = str(path)
            if name == f'/proc/{self.pid}/cgroup':
                return '0::/system.slice/'+self.unit+'\n'
            if name == '/proc/sys/kernel/random/boot_id':
                return 'boot\n'
            if name == f'/proc/{self.pid}/stat':
                return '4321 (python3) S ' + '0 '*18 + '99 0\n'
            if name == f'/proc/{self.pid}/status':
                return 'Uid:\t0\t0\t0\t0\n'
            raise AssertionError(name)
        def trusted(path, limit):
            if Path(path) == self.state.with_suffix('.transaction.json'):
                raw = json.dumps(self.journal).encode()
                if getattr(self, 'enforce_limit', False) and len(raw) > limit:
                    raise ValueError('transaction journal exceeds its read bound')
                return raw
            if Path(path) == self.state:
                return json.dumps(self.cfg).encode()
            return b'x'
        def run(*argv):
            self.assertEqual(argv[:3], ('systemctl','show',self.unit))
            return ('\n'.join(k+'='+v for k,v in self.facts.items())+'\n').encode()
        cmd = (b'/usr/bin/python3\0-I\0-B\0'+str(self.source).encode()+b'\0'+
               self.journal['action'].encode()+b'\0')
        if self.journal['action']=='apply':
            cmd+=b'--config\0'+str(verifier.gateway.CONFIG_PATH).encode()+b'\0'
        parsed = {key:self.cfg[key] for key in
                  ('schema','lan','listen_port','client_config','ip_families')}
        with mock.patch.object(Path, 'read_text', read_text), \
             mock.patch.object(Path, 'read_bytes', return_value=cmd), \
             mock.patch.object(monitor, 'trusted_read', side_effect=trusted), \
             mock.patch.object(monitor, 'run', side_effect=run), \
             mock.patch.object(monitor, '_assessment_holder_rows',
                               return_value=rows if rows is not None else self.rows), \
             mock.patch.object(monitor, 'actor_module', return_value=types.SimpleNamespace(
                               _alive=lambda _fd: self.alive)), \
             mock.patch.object(monitor.os, 'pidfd_open', return_value=77, create=True), \
             mock.patch.object(monitor.os, 'close'), \
             mock.patch.object(monitor.os, 'stat',
                               return_value=types.SimpleNamespace(st_ino=3)), \
             mock.patch.object(monitor.os.path, 'samefile', return_value=True), \
             mock.patch.object(verifier.gateway, 'config', return_value=parsed), \
             mock.patch.object(verifier.gateway, 'source_hashes',
                               return_value=self.current_sources), \
             mock.patch.object(verifier.gateway, 'closing_transition_snapshot',
                               side_effect=(None if self.closing_valid else
                                            verifier.gateway.Refused('changed closing state'))), \
             mock.patch.object(verifier.gateway, 'closing_before_source_manifest',
                               return_value=self.cfg['source_hashes']), \
             mock.patch.object(verifier.gateway, 'generation',
                               return_value=self.cfg['generations']['eth0']):
            return monitor._authenticated_gateway_transaction_holder(
                types.SimpleNamespace(), self.rows, time.monotonic()+10)

    def test_full_size_transaction_journal_is_read_within_its_bound(self):
        # The controller pins ~37 sources in its transaction journal (5.7 KB
        # in KVM); the holder read it with a 4 KiB bound and would refuse
        # every real held transaction (the bound fixed in the controller in
        # b9cd4576).
        sources = {f'/usr/local/lib/aegis/helpers/lib/source-{i:02d}.py': 'a' * 64
                   for i in range(40)}
        self.cfg['source_hashes'] = self.journal['source_hashes'] = sources
        self.current_sources = sources
        self.enforce_limit = True
        self.assertGreater(len(json.dumps(self.journal).encode()), 4096)
        self.assertTrue(self.exercise())

    def test_exact_live_pid1_source_and_transaction_admitted_only_for_wait(self):
        self.assertTrue(self.exercise())

    def test_mutated_or_replaced_holder_refuses(self):
        mutations = (
            ('boot_id', 'other'), ('pid', 4322), ('start', 100),
            ('invocation_id', 'b'*32), ('controller_sha256', '0'*64),
            ('unit_sha256', '0'*64), ('action', 'apply'),
        )
        for key, value in mutations:
            with self.subTest(key=key):
                previous = self.journal[key]
                self.journal[key] = value
                with self.assertRaises(ValueError):
                    self.exercise()
                self.journal[key] = previous
        self.facts['ControlGroup'] = '/system.slice/foreign.service'
        with self.assertRaises(ValueError):self.exercise()
        self.facts['ControlGroup'] = '/system.slice/'+self.unit
        self.alive = False
        with self.assertRaises(ValueError):self.exercise()
        self.alive = True
        self.assertFalse(self.exercise(rows=[]))
        replacement=[self.rows[0].copy()]
        replacement[0][4]='4322'
        with self.assertRaises(ValueError):self.exercise(rows=replacement)

    def test_apply_holder_requires_exact_pid1_oneshot_main_process(self):
        # A Type=oneshot ExecStart is PID1's MainPID with ControlPID 0.
        self.unit='aegis-auto-gateway-apply.service'
        self.journal['action']='apply'
        self.facts={'MainPID':str(self.pid),'ControlPID':'0',
                    'ActiveState':'activating','InvocationID':'a'*32,
                    'ControlGroup':'/system.slice/'+self.unit}
        self.assertTrue(self.exercise())
        self.facts['MainPID']='4322'
        with self.assertRaises(ValueError):self.exercise()
        self.facts.update(MainPID='0', ControlPID=str(self.pid))
        with self.assertRaises(ValueError):self.exercise()
        self.facts.update(MainPID=str(self.pid), ControlPID='0')
        self.journal['config_path']='/etc/aegis/foreign.json'
        with self.assertRaises(ValueError):self.exercise()

    def test_optout_holder_requires_exact_pid1_oneshot_main_process(self):
        self.unit='aegis-auto-gateway-optout.service'
        self.journal['action']='opt-out'
        self.facts={'MainPID':str(self.pid),'ControlPID':'0',
                    'ActiveState':'activating','InvocationID':'a'*32,
                    'ControlGroup':'/system.slice/'+self.unit}
        self.assertTrue(self.exercise())
        self.facts['MainPID']='0'
        with self.assertRaises(ValueError):self.exercise()

    def test_close_holder_is_the_authority_control_process(self):
        self.unit='aegis-auto-gateway-authority.service'
        self.journal['action']='close'
        self.facts={'MainPID':'0','ControlPID':str(self.pid),
                    'ActiveState':'deactivating','InvocationID':'a'*32,
                    'ControlGroup':'/system.slice/'+self.unit}
        self.assertTrue(self.exercise())
        self.facts.update(MainPID=str(self.pid), ControlPID='0')
        with self.assertRaises(ValueError):self.exercise()

    def test_closing_holder_wait_requires_source_bound_transition(self):
        self.unit='aegis-auto-gateway-optout.service'
        self.journal['action']='opt-out'
        self.facts={'MainPID':str(self.pid),'ControlPID':'0',
                    'ActiveState':'activating','InvocationID':'a'*32,
                    'ControlGroup':'/system.slice/'+self.unit}
        self.cfg['status']='closing_units'
        self.cfg['closing']={'phase':'client_41'}
        removed='/etc/systemd/system/aegis-client.service.d/41-gateway-config.conf'
        self.cfg['source_hashes'][removed]=hashlib.sha256(b'x').hexdigest()
        self.journal['source_hashes']=dict(self.cfg['source_hashes'])
        self.current_sources={key:value for key,value in self.cfg['source_hashes'].items()
                              if key!=removed}
        self.assertTrue(self.exercise())
        self.closing_valid=False
        with self.assertRaises(ValueError):self.exercise()
        self.closing_valid=True
        prior=self.journal['source_hashes']
        self.journal['source_hashes']={'/foreign': 'f'*64}
        with self.assertRaises(ValueError):self.exercise()
        self.journal['source_hashes']=prior

    def test_short_transaction_orders_assessment_before_state_and_archives_failure(self):
        gateway=verifier.gateway
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            state=root/'gateway-b14.json'
            state.write_text(json.dumps(self.cfg))
            sidecar=root/'device-guard.conf.assessment.lock'
            sidecar.write_bytes(b'')
            sidecar.chmod(0o600)
            order=[]
            actual_fstat=os.fstat
            def owned(fd):
                st=actual_fstat(fd)
                return types.SimpleNamespace(st_mode=st.st_mode,st_uid=0,
                    st_nlink=st.st_nlink,st_size=st.st_size,st_dev=st.st_dev,st_ino=st.st_ino)
            def flock(fd,flags):
                inode=actual_fstat(fd).st_ino
                order.append('assessment' if inode==sidecar.stat().st_ino else 'state')
            def read_text(path,*_args,**_kwargs):
                if str(path)==f'/proc/{os.getpid()}/stat':
                    return f'{os.getpid()} (python3) S '+'0 '*18+'99 0\n'
                if str(path)=='/proc/sys/kernel/random/boot_id':return 'boot\n'
                raise AssertionError(path)
            with mock.patch.object(gateway,'ASSESSMENT_LOCK',sidecar), \
                 mock.patch.object(gateway,'AUTHORITY_UNIT',root/'authority.service'), \
                 mock.patch.object(gateway,'source_hashes',return_value=self.cfg['source_hashes']), \
                 mock.patch.object(gateway,'live_source_hashes',return_value=self.cfg['source_hashes']), \
                 mock.patch.object(gateway,'generation',return_value=self.cfg['generations']['eth0']), \
                 mock.patch.object(gateway,'read_root_file',
                                   side_effect=lambda path,_max:state.read_bytes() if path==state else b'x'), \
                 mock.patch.object(Path,'read_text',read_text), \
                 mock.patch.object(gateway.os,'fstat',side_effect=owned), \
                 mock.patch.object(gateway.fcntl,'flock',side_effect=flock), \
                 mock.patch.object(sys,'argv',['controller.py','serve']), \
                 mock.patch.dict(os.environ,{'INVOCATION_ID':'a'*32}):
                with gateway.authority_transaction(state):pass
                self.assertEqual(order,['assessment','state'])
                self.assertFalse(state.with_suffix('.transaction.json').exists())
                with self.assertRaisesRegex(RuntimeError,'injected'):
                    with gateway.authority_transaction(state):
                        raise RuntimeError('injected')
                self.assertEqual(len(list(root.glob('gateway-b14.transaction.json.failed.*'))),1)
                self.assertFalse(state.with_suffix('.transaction.json').exists())


if __name__ == '__main__':
    unittest.main()
