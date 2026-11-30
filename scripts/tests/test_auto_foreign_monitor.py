#!/usr/bin/env python3
"""Exercise the actual event loop's event-loss and bounded scheduling paths."""
import contextlib
import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))
sys.path.insert(0,str(Path(__file__).resolve().parent))
import aegis_auto_foreign_monitor as p
from module_scoped_fakes import scoped_mock


class Monitor(unittest.TestCase):
    def drive_slow_policy(self, kind):
        """Real monitor -> stable proof -> run/_wait, with deterministic children."""
        import copy
        import json
        clock=[0.0];children=[];reads=[];assessments=[]
        rules={'nftables':[
            {'table':{'family':'inet','name':'filter'}},
            {'chain':{'family':'inet','table':'filter','name':'out',
                      'type':'filter','hook':'output','prio':0,'policy':'accept'}},
            {'rule':{'family':'inet','table':'filter','chain':'out','expr':[{'drop':None}]}}]}
        changed=copy.deepcopy(rules)
        changed['nftables'][-1]['rule']['expr']=[{'accept':None}]
        def projection(value):
            rows=p._foreign_policy.assess_rules(value,{'ip':b'','ip6':b''},[b'',b''])
            return {'foreign_projection_sha256':p._foreign_policy.digest(rows)}
        original=projection(rules)
        class Child:
            def __init__(self,output):
                self.output=output;self.returncode=None;self.killed=False
                self.finish=clock[0]+4.0
            def poll(self):return self.returncode
            def kill(self):self.killed=True;self.returncode=-9
            def wait(self,timeout=None):
                if self.returncode is not None:return self.returncode
                if kind=='hang' or clock[0]+timeout < self.finish:
                    clock[0]+=timeout
                    # Even a syntactically complete prefix is not a result
                    # until exit success; never accept a timed-out child's file.
                    self.output.write(json.dumps(rules).encode())
                    raise subprocess.TimeoutExpired('slow-reader',timeout)
                clock[0]=self.finish
                self.output.write(b'{"nftables":' if kind=='partial'
                                  else json.dumps(changed if kind=='changed' else rules).encode())
                self.returncode=0
                return 0
        def spawn(argv,output,errors):
            child=Child(output);children.append(child);return child,None
        def assess(*args,**kwargs):
            self.assertTrue(kwargs['require_guard'])
            self.assertEqual(state()[1]['armed'],'1','retry must keep the guard armed')
            assessments.append(clock[0])
            if len(assessments)==1:return original
            reads.append(clock[0])
            return projection(p.decode(p._foreign_policy.run(*p.RULESET_ARGV)))
        class Socket:
            def __init__(self,*args):pass
            def bind(self,*args):pass
        def state():
            # Leave the loop after a successful second assessment, not a retry.
            # An admitted projection change is recorded and the monitor keeps
            # running, so the changed case ends the same way as an unchanged one.
            armed='0' if len(assessments)>=3 and kind in ('same','changed') else '1'
            return b'',{'armed':armed,'uplink':'eth0'}
        def select(*args):
            clock[0]+=args[-1]
            return [],[],[]
        # One ExitStack: CPython refuses more than 20 statically nested blocks,
        # and this many patches in a single with statement cross that limit.
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(p.socket,'AF_NETLINK',16,create=True))
            stack.enter_context(mock.patch.object(p.socket,'SOCK_NONBLOCK',0x800,create=True))
            stack.enter_context(mock.patch.object(p.socket,'socket',side_effect=Socket))
            stack.enter_context(mock.patch.object(p.os,'geteuid',return_value=0))
            stack.enter_context(mock.patch.object(p.select,'select',side_effect=select))
            stack.enter_context(mock.patch.object(p.time,'monotonic',side_effect=lambda:clock[0]))
            stack.enter_context(mock.patch.object(p,'guard_lock',side_effect=lambda **_:contextlib.nullcontext()))
            stack.enter_context(mock.patch.object(p,'state',side_effect=state))
            stack.enter_context(mock.patch.object(p,'get_generation',return_value=7))
            stack.enter_context(mock.patch.object(p,'link_identities',return_value=frozenset()))
            stack.enter_context(mock.patch.object(p,'assessment_options',return_value={}))
            stack.enter_context(mock.patch.object(p,'assess_foreign_policy',side_effect=assess))
            stack.enter_context(mock.patch.object(p,'cgroup_members'))
            stack.enter_context(mock.patch.object(p,'_open_policy_inotify',return_value=99))
            stack.enter_context(mock.patch.object(p,'_open_mount_watch',return_value=100))
            stack.enter_context(mock.patch.object(p.os,'close'))
            stack.enter_context(mock.patch.object(p,'_quiet_snapshot',return_value={}))
            stack.enter_context(mock.patch.object(p,'shutdown_freeze',return_value=('ordinary',False)))
            stack.enter_context(mock.patch.object(p.subprocess,'run',side_effect=AssertionError('retry changed network policy')))
            revoke = stack.enter_context(mock.patch.object(p,'revoke'))
            stack.enter_context(mock.patch.object(p._foreign_policy,'_spawn',side_effect=spawn))
            import io
            stdout=io.StringIO()
            stack.enter_context(contextlib.redirect_stdout(stdout))
            p.monitor()
        self.assertTrue(all(child.returncode is not None for child in children))
        return revoke.call_count,reads,children,clock[0],stdout.getvalue()

    def test_slow_unchanged_policy_retries_without_revoke(self):
        revokes,reads,children,_,_=self.drive_slow_policy('same')
        self.assertEqual(revokes,0)
        self.assertEqual(len(reads),2)
        self.assertTrue(children[0].killed)
        self.assertFalse(children[1].killed)

    def test_slow_admitted_projection_change_is_recorded_without_revoke(self):
        revokes,reads,_,_,out=self.drive_slow_policy('changed')
        self.assertEqual(revokes,0)
        self.assertEqual(len(reads),2)
        self.assertIn('safe_foreign_policy_drift',out)

    def test_hanging_reader_exhausts_shared_budget_and_revokes(self):
        revokes,reads,children,finished,_=self.drive_slow_policy('hang')
        self.assertEqual(revokes,1)
        self.assertEqual(len(reads),3)
        self.assertEqual(finished-reads[0],15.0)
        self.assertTrue(all(child.killed for child in children))

    def test_slow_partial_output_is_not_admitted_or_retried_as_timeout(self):
        revokes,reads,_,_,_=self.drive_slow_policy('partial')
        self.assertEqual(revokes,1)
        self.assertEqual(len(reads),2)

    def test_pinned_prejournal_watchdog_and_guardian_borrow_witness_only(self):
        from types import SimpleNamespace
        fd=os.open('/dev/null',os.O_RDONLY)
        try:
            actor=SimpleNamespace(JOURNAL=Path('/nonexistent-aegis-test-journal'))
            facts={'InvocationID':'a'*32,'ControlGroup':'/system.slice/actor'}
            with mock.patch.object(p.os.path,'lexists',return_value=False), \
                 mock.patch.object(p,'_witness_denied') as denied:
                for unit in ('aegis-auto-guardian.service',
                             'aegis-auto-guardian-watchdog.service'):
                    context=p._borrow_context(actor,unit,facts,fd,False)
                    self.assertTrue(context['witness_only'])
                    self.assertIsNone(context['private_unit'])
                    self.assertEqual(context['actor_unit'],unit)
                    os.close(context['actor_pidfd'])
                self.assertEqual(denied.call_count,2)
        finally:os.close(fd)

    def test_transition_pid1_facts_require_exact_loaded_source_and_scope(self):
        values={'LoadState':'loaded','ActiveState':'activating','SubState':'start',
                'Type':'oneshot','Result':'success','MainPID':'4242',
                'ControlPID':'0','InvocationID':'a'*32,
                'ControlGroup':'/system.slice/'+p.TRANSITION_UNIT,
                'FragmentPath':str(p.TRANSITION_UNIT_FILE),'DropInPaths':''}
        def read(*_argv):
            return '\n'.join(k+'='+v for k,v in values.items()).encode()+b'\n'
        with mock.patch.object(p,'run',side_effect=read):
            self.assertEqual(p._transition_facts(),values)
            for key,bad in (('Type','simple'),
                            ('DropInPaths','/tmp/override.conf'),
                            ('FragmentPath','/tmp/foreign.service'),
                            ('ControlGroup','/system.slice/foreign.service'),
                            ('InvocationID','unknown')):
                with self.subTest(key=key):
                    old=values[key];values[key]=bad
                    with self.assertRaises(ValueError):p._transition_facts()
                    values[key]=old

    def test_transition_pidfd_exit_waits_for_same_pid1_publication(self):
        before={'LoadState':'loaded','ActiveState':'activating','SubState':'start',
                'Type':'oneshot','Result':'success','MainPID':'4242',
                'ControlPID':'0','InvocationID':'a'*32,
                'ControlGroup':'/system.slice/'+p.TRANSITION_UNIT,
                'FragmentPath':str(p.TRANSITION_UNIT_FILE),'DropInPaths':''}
        self.assertFalse(p._transition_publication(before,before))
        publishing={**before,'MainPID':'0'}
        self.assertFalse(p._transition_publication(before,publishing))
        published={**publishing,'ActiveState':'active','SubState':'exited',
                   'ControlGroup':''}
        self.assertTrue(p._transition_publication(before,published))
        for changed in ({**published,'InvocationID':'b'*32},
                        {**published,'ControlGroup':'/system.slice/foreign.service'},
                        {**published,'ControlPID':'5252'},
                        {**published,'MainPID':'5252'},
                        {**published,'Type':'simple'},
                        {**published,'SubState':'running'},
                        {**published,'ActiveState':'failed'},
                        {**published,'Result':'exit-code'},
                        {**before,'ControlPID':'5252'},
                        {**before,'ControlGroup':''},
                        {**before,'MainPID':'5252'},
                        {**before,'SubState':'start-post'}):
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):p._transition_publication(before,changed)

    def test_transition_pid1_empty_cgroup_only_after_successful_oneshot_exit(self):
        values={'LoadState':'loaded','ActiveState':'active','SubState':'exited',
                'Type':'oneshot','Result':'success','MainPID':'0','ControlPID':'0',
                'InvocationID':'a'*32,'ControlGroup':'',
                'FragmentPath':str(p.TRANSITION_UNIT_FILE),'DropInPaths':''}
        def read(*_argv):
            return '\n'.join(k+'='+v for k,v in values.items()).encode()+b'\n'
        with mock.patch.object(p,'run',side_effect=read):
            self.assertEqual(p._transition_facts(),values)
            for key,bad in (('ActiveState','activating'),('SubState','start'),
                            ('Type','simple'),('Result','exit-code'),
                            ('MainPID','4242'),('ControlPID','4242'),
                            ('ControlGroup','/system.slice/foreign.service')):
                with self.subTest(key=key):
                    old=values[key];values[key]=bad
                    with self.assertRaises(ValueError):p._transition_facts()
                    values[key]=old

    def test_transition_pidfd_death_during_pid1_read_admits_only_same_publication(self):
        before={'LoadState':'loaded','ActiveState':'activating','SubState':'start',
                'Type':'oneshot','Result':'success','MainPID':'4242','ControlPID':'0',
                'InvocationID':'a'*32,
                'ControlGroup':'/system.slice/'+p.TRANSITION_UNIT,
                'FragmentPath':str(p.TRANSITION_UNIT_FILE),'DropInPaths':''}
        completed={**before,'ActiveState':'active','SubState':'exited',
                   'MainPID':'0','ControlGroup':''}
        publishing={**before,'MainPID':'0'}
        self.assertFalse(p._transition_sample_after_read(before,before,True))
        self.assertTrue(p._transition_sample_after_read(before,publishing,False))
        self.assertTrue(p._transition_sample_after_read(before,completed,False))
        for changed,alive in ((publishing,True),(completed,True),
                              ({**completed,'InvocationID':'b'*32},False),
                              ({**completed,'ControlPID':'4242'},False),
                              ({**completed,'ControlGroup':'/system.slice/foreign.service'},False)):
            with self.subTest(changed=changed,alive=alive):
                with self.assertRaises(ValueError):
                    p._transition_sample_after_read(before,changed,alive)

    def test_transition_wait_rejects_wrong_oneshot_pid_role_before_source(self):
        from types import SimpleNamespace
        good={'ActiveState':'activating','SubState':'start',
              'MainPID':'4242','ControlPID':'0'}
        for wrong in ({**good,'ControlPID':'4242'},
                      {**good,'MainPID':'0'},
                      {**good,'MainPID':'foreign'},
                      {**good,'SubState':'start-pre'},
                      {**good,'ActiveState':'active'}):
            with self.subTest(wrong=wrong), \
                 mock.patch.object(p,'actor_module',return_value=SimpleNamespace()), \
                 mock.patch.object(p,'_transition_facts',return_value=wrong), \
                 mock.patch.object(p,'_transition_source') as source:
                with self.assertRaises(p.LeaseUnavailable):
                    p._wait_authenticated_transition(-1,None)
                source.assert_not_called()

    def test_boot_monitor_waits_for_oneshot_without_dependency_cycle(self):
        root=Path(__file__).resolve().parents[2]
        monitor=(root/'packaging/systemd/aegis-foreign-policy-monitor.service').read_text()
        transition=(root/'packaging/systemd/aegis-auto-terminal-transition.service').read_text()
        self.assertIn('After=local-fs.target ufw.service aegis-device-egress-guard.service '
                      'aegis-auto-guardian-watchdog.service aegis-auto-terminal-transition.service',monitor)
        self.assertIn('Before=aegis-auto-guardian.service network-pre.target',transition)
        self.assertNotIn('aegis-foreign-policy-monitor.service',transition)

    def test_authenticated_transition_mutation_blocks_before_and_after_stop(self):
        from types import SimpleNamespace
        actions=[]
        def command(argv,**_kwargs):
            actions.append(tuple(argv))
            return SimpleNamespace(returncode=0)
        actor=SimpleNamespace(_alive=lambda _fd:False)
        with mock.patch.object(p,'publish_drift',side_effect=lambda *_:actions.append(('drift',))), \
             mock.patch.object(p.subprocess,'run',side_effect=command), \
             mock.patch.object(p,'actor_module',return_value=actor), \
             mock.patch.object(p,'_witness_denied'), \
             mock.patch.object(p,'_isolated_deny_policy_sha',return_value=('a','b')), \
             mock.patch.object(p,'state',return_value=(b'',{'uplink':'eth0'})), \
             mock.patch.object(p,'assess_foreign_policy',side_effect=ValueError('foreign ACCEPT')) as foreign, \
             mock.patch.object(p,'stop_owned_units',side_effect=lambda *_:actions.append(('clients',)) or True):
            p._revoke_borrowed_transition(17,19)
            foreign.assert_not_called()  # the sticky unsafe rule is not admitted
        self.assertEqual(actions[0],('drift',))
        self.assertEqual(actions[1],('/bin/bash',p.HELPER,'block'))
        self.assertEqual(actions[2],('clients',))
        self.assertEqual(actions[3],('systemctl','stop',p.TRANSITION_UNIT))
        self.assertEqual(actions[4],('/bin/bash',p.HELPER,'block'))
        self.assertEqual(actions[5],('clients',))

    def test_transition_revoke_never_accepts_failed_stop_or_block(self):
        from types import SimpleNamespace
        actor=SimpleNamespace(_alive=lambda _fd:True)
        with mock.patch.object(p,'publish_drift'), \
             mock.patch.object(p.subprocess,'run',return_value=SimpleNamespace(returncode=0)), \
             mock.patch.object(p,'actor_module',return_value=actor), \
             mock.patch.object(p,'_witness_denied'), \
             mock.patch.object(p,'_isolated_deny_policy_sha',return_value=('a','b')), \
             mock.patch.object(p,'state',return_value=(b'',{'uplink':'eth0'})), \
             mock.patch.object(p,'stop_owned_units',return_value=True):
            with self.assertRaises(ValueError):p._revoke_borrowed_transition(17,19)

    def test_emergency_force_block_bypasses_both_no_write_shortcuts(self):
        helper=(Path(__file__).resolve().parents[1]/'aegis-device-egress-guard.sh').read_text()
        self.assertEqual(helper.count('"${AEGIS_AUTO_FORCE_BLOCK:-}" != 1 &&'),2)
        self.assertIn("'AEGIS_AUTO_FORCE_BLOCK':'1'",
                      (Path(__file__).resolve().parents[1]/'lib'/'aegis_auto_foreign_monitor.py').read_text())

    @unittest.skipUnless(__import__('os').geteuid()==0,'root-owned kernel flock fixture')
    def test_exact_transition_completion_reacquires_before_snapshot(self):
        import fcntl,tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                def completed(_fd,_original):
                    fcntl.flock(held,fcntl.LOCK_UN)
                with mock.patch.object(p,'LOCK',path), \
                     mock.patch.object(p,'borrow_actor_guard',side_effect=p.LeaseUnavailable), \
                     mock.patch.object(p,'_wait_authenticated_transition',side_effect=completed) as wait:
                    with p.guard_lock() as received:
                        self.assertIsNone(p._BORROW_CONTEXT)
                        self.assertEqual(os.fstat(received).st_ino,os.fstat(held).st_ino)
                    wait.assert_called_once()
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(held)

    @unittest.skipUnless(__import__('os').geteuid()==0,'root-owned kernel flock fixture')
    def test_unknown_new_writer_after_transition_stays_sticky(self):
        import fcntl,tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with mock.patch.object(p,'LOCK',path), \
                     mock.patch.object(p,'borrow_actor_guard',side_effect=p.LeaseUnavailable), \
                     mock.patch.object(p,'_wait_authenticated_transition'), \
                     mock.patch.object(p,'publish_drift') as sticky, \
                     mock.patch.object(p,'stop_owned_units',return_value=True) as stops:
                    with self.assertRaises(p.LeaseUnavailable):
                        with p.guard_lock():self.fail('unknown successor writer admitted')
                    sticky.assert_called_once_with(True)
                    stops.assert_called_once()
            finally:os.close(held)

    def test_installed_manager_ready_control_helpers_can_lend_only_original_ofd(self):
        """Portable protocol control; real PID1/pidfd proof has its own Linux fixture."""
        import fcntl
        from types import SimpleNamespace
        real_stat, real_text, real_bytes, real_iter = os.stat, Path.read_text, Path.read_bytes, Path.iterdir
        for manager in ('NetworkManager.service', 'systemd-networkd.service'):
            for action, root_uid in ((b'bind-manager', True), (b'manager-ready', True),
                                     (b'unknown-ready', True), (b'manager-ready', False)):
                with self.subTest(manager=manager, action=action, root_uid=root_uid), tempfile.TemporaryDirectory() as folder:
                    lock = Path(folder)/'guard.lock'
                    held = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    identity = os.fstat(held)
                    def guard_identity(fd):
                        value = os.fstat(fd)
                        self.assertEqual((value.st_dev,value.st_ino), (identity.st_dev,identity.st_ino))
                    actor = SimpleNamespace(Refused=RuntimeError, _alive=lambda _fd:True,
                        _pidfd_pid=lambda _fd:4242, _guard_identity=guard_identity)
                    facts = {'ControlPID':'4242','MainPID':'4241','ActiveState':'activating',
                        'InvocationID':'a'*32, 'ControlGroup':'/system.slice/'+manager}
                    def unit_facts(unit):
                        if unit != manager:raise ValueError('not this actor')
                        return facts
                    def text(path, *args, **kwargs):
                        if str(path)=='/proc/4242/status':
                            return 'Uid:\t0\t0\t0\t0\n' if root_uid else 'Uid:\t1\t1\t1\t1\n'
                        if str(path)=='/proc/4242/cgroup':return '0::/system.slice/'+manager+'\n'
                        return real_text(path,*args,**kwargs)
                    def raw(path, *args, **kwargs):
                        if str(path)=='/proc/4242/cmdline':
                            return b'/bin/bash\0'+p.HELPER.encode()+b'\0'+action+b'\0'
                        return real_bytes(path,*args,**kwargs)
                    def stat_path(path, *args, **kwargs):
                        if str(path) in ('/proc/4242/ns/net','/proc/self/ns/net'):
                            return SimpleNamespace(st_ino=1234)
                        return real_stat(path,*args,**kwargs)
                    descriptor = SimpleNamespace(name='9', stat=lambda:os.fstat(held))
                    def descriptors(path):
                        return iter((descriptor,)) if str(path)=='/proc/4242/fd' else real_iter(path)
                    library = SimpleNamespace(pidfd_getfd=mock.Mock(side_effect=lambda *_args:os.dup(held)))
                    borrowed = context = None
                    try:
                        with mock.patch.object(p,'LOCK',lock), \
                             mock.patch.object(p,'_borrow_rotation_guard',return_value=None), \
                             mock.patch.object(p,'actor_module',return_value=actor), \
                             mock.patch.object(p,'state',return_value=(b'',{'manager':manager})), \
                             mock.patch.object(p,'_actor_facts',side_effect=unit_facts), \
                             mock.patch.object(p,'_LIBC',library), \
                             mock.patch.object(p.os,'pidfd_open',create=True,
                                               side_effect=lambda *_args:os.open(lock,os.O_RDONLY)), \
                             mock.patch.object(Path,'read_text',text), \
                             mock.patch.object(Path,'read_bytes',raw), \
                             mock.patch.object(Path,'iterdir',descriptors), \
                             mock.patch.object(p.os,'stat',stat_path):
                            if action==b'unknown-ready' or not root_uid:
                                with self.assertRaises(p.LeaseUnavailable):p.borrow_actor_guard()
                                library.pidfd_getfd.assert_not_called()
                            else:
                                borrowed, context = p.borrow_actor_guard()
                                self.assertEqual(context['actor_unit'], manager)
                                self.assertTrue(context['transient'])
                                library.pidfd_getfd.assert_called_once()
                                # A borrowed locked OFD with no authenticated
                                # context must never be treated as ours.
                                with mock.patch.object(p,'_borrow_context',return_value=None):
                                    with self.assertRaises(p.LeaseUnavailable):p.borrow_actor_guard()
                        other = os.open(lock,os.O_RDONLY)
                        try:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(other,fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:os.close(other)
                    finally:
                        if borrowed is not None:os.close(borrowed)
                        if context is not None:os.close(context['actor_pidfd'])
                        os.close(held)

    def setUp(self):
        # Contended-lock tests exercise an AUTO v2 lease. Give the monitor a
        # real trusted v2 state so its ordinary-v1 branch cannot be selected
        # by an absent installed host state in the disposable Linux fixture.
        if sys.platform != 'linux' or os.geteuid() != 0:
            return
        temporary = tempfile.TemporaryDirectory(prefix='aegis-monitor-v2-', dir='/run')
        self.addCleanup(temporary.cleanup)
        state = Path(temporary.name) / 'device-guard.conf'
        state.write_bytes(b'schema=aegis_device_guard_v2\n')
        state.chmod(0o600)
        patcher = mock.patch.object(p, 'STATE', state)
        patcher.start()
        self.addCleanup(patcher.stop)

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0,
                         'root Linux flock fixture')
    def test_real_v1_state_waits_for_ordinary_writer_without_auto_borrow(self):
        import fcntl
        import threading

        state = p.STATE.parent / 'ordinary-v1.conf'
        state.write_bytes(b'\n'.join((
            b'schema=aegis_device_guard_v1', b'armed=1',
            b'service=aegis-client.service', b'uplink=fixture0',
            b'manager=networking.service', b'capture_interface=aegis-tun0',
            b'management_ipv4=198.18.1.1', b'management_ipv6=',
            b'management_ports=22', b'dhcp4=0', b'dhcp6=0',
            b'initramfs_network=absent_verified', b'')))
        state.chmod(0o600)
        lock = state.parent / 'guard.lock'
        lock.touch(mode=0o600)
        held = os.open(lock, os.O_RDONLY)
        release = threading.Timer(0.05, fcntl.flock,
                                  args=(held, fcntl.LOCK_UN))
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.object(p, 'STATE', state), \
                 mock.patch.object(p, 'LOCK', lock), \
                 mock.patch.object(p, '_ordinary_v1_writer_alive', return_value=True), \
                 mock.patch.object(p, 'borrow_actor_guard',
                                   side_effect=AssertionError('AUTO borrow used')):
                self.assertTrue(p._ordinary_v1_without_auto_lease())
                release.start()
                with p.guard_lock() as received:
                    self.assertEqual(os.fstat(received).st_ino, lock.stat().st_ino)
                (state.parent / 'auto-guardian-install.json').write_text('{}')
                with self.assertRaisesRegex(ValueError, 'overlaps an AUTO lease'):
                    p._ordinary_v1_without_auto_lease()
        finally:
            if release.ident is not None:
                release.join(timeout=1)
            os.close(held)

    @unittest.skipUnless(hasattr(__import__('os'),'pidfd_open'),'Linux PIDFD')
    def test_proc_exit_wait_uses_real_pidfd_without_borrowing_authority(self):
        import os,select,subprocess
        from types import SimpleNamespace
        def alive(fd):
            watcher=select.poll();watcher.register(fd,select.POLLIN)
            return not watcher.poll(0)
        child=subprocess.Popen(['/bin/sleep','0.03'])
        fd=os.pidfd_open(child.pid,0)
        try:
            self.assertTrue(p._completed_actor_after_proc_error(SimpleNamespace(_alive=alive),fd))
            child.wait(timeout=2)
        finally:
            os.close(fd)
            if child.poll()is None:child.kill();child.wait(timeout=2)

    def test_proc_error_waits_only_for_kernel_proven_actor_exit(self):
        import select
        from types import SimpleNamespace
        watcher=mock.Mock();watcher.poll.return_value=[(9,select.POLLIN)]
        actor=SimpleNamespace(_alive=mock.Mock(side_effect=[True,False]))
        with mock.patch.object(p.select,'poll',return_value=watcher):
            self.assertTrue(p._completed_actor_after_proc_error(actor,9))
        watcher.poll.assert_called_once_with(200)
        actor._alive.side_effect=[True,True]
        watcher.reset_mock()
        with mock.patch.object(p.select,'poll',return_value=watcher):
            self.assertFalse(p._completed_actor_after_proc_error(actor,9))
        watcher.poll.assert_called_once_with(200)

    def test_watchdog_ready_transition_keeps_exact_borrowed_owner(self):
        import json
        from types import SimpleNamespace
        before={'ActiveState':'activating','MainPID':'123','ControlPID':'0',
                'InvocationID':'a'*32,
                'ControlGroup':'/system.slice/aegis-auto-guardian-watchdog.service'}
        after=dict(before,ActiveState='active')
        context={'actor_unit':'aegis-auto-guardian-watchdog.service',
                 'actor_pidfd':9,'actor_facts':before,'private_unit':'owned',
                 'private_invocation':'b'*32,'private_main_pid':456}
        actor=SimpleNamespace(JOURNAL=Path('/unused'),_alive=mock.Mock(return_value=True),
                              _guard_identity=mock.Mock())
        journal={'boot_id':'boot','private_unit':'owned','invocation_id':'b'*32,'private_main_pid':456}
        with mock.patch.object(p,'trusted_read',return_value=json.dumps(journal).encode()):
            with mock.patch.object(p.Path,'read_text',return_value='boot'):
                p._borrowed_actor_stable(actor,context,after,7)
                self.assertTrue(p._same_actor_or_watchdog_ready(context['actor_unit'],before,after))
                self.assertFalse(p._same_actor_or_watchdog_ready('aegis-auto-guardian.service',before,after))
                self.assertFalse(p._same_actor_or_watchdog_ready(context['actor_unit'],after,before))
            actor._guard_identity.assert_called_once_with(7)
            for changed in (dict(after,MainPID='999'),dict(after,InvocationID='c'*32),
                            dict(after,ControlPID='7'),dict(after,ActiveState='deactivating')):
                with self.assertRaises(ValueError):
                    p._borrowed_actor_stable(actor,context,changed,7)
            actor._alive.return_value=False
            with self.assertRaises(ValueError):
                p._borrowed_actor_stable(actor,context,after,7)
        actor._alive.return_value=True
        with mock.patch.object(p,'trusted_read',return_value=json.dumps(
                dict(journal,private_main_pid=999)).encode()):
            with mock.patch.object(p.Path,'read_text',return_value='boot'):
                with self.assertRaises(ValueError):
                    p._borrowed_actor_stable(actor,context,after,7)

    def test_refusal_coordinates_never_include_exception_contents(self):
        try:raise ValueError('PRIVATE_SENTINEL parser bytes')
        except ValueError as error:
            value=p.refusal_coordinates(error)
            held=error
        self.assertEqual(value,{'event':'foreign_policy_refused','source':'unknown','line':0})
        self.assertNotIn('PRIVATE_SENTINEL',str(value))
        held.inner = 'kernel guard differs from trusted v2 renderer'
        named = p.refusal_coordinates(held)
        self.assertEqual(named['check'], 'kernel guard differs from trusted v2 renderer')
        held.inner = 'meta oif "PRIVATE_SENTINEL"'
        hidden = p.refusal_coordinates(held)
        self.assertNotIn('check', hidden)
        self.assertNotIn('PRIVATE_SENTINEL', str(hidden))

    def test_snapshot_diagnostics_are_closed_and_do_not_add_a_retry(self):
        error=p.PolicySnapshotChanged({'nftables':[]},
            {'nftables':[{'PRIVATE_SENTINEL':{'secret':'private-rule'}}]})
        error.generation_before=7;error.generation_after=7
        report=p.refusal_coordinates(error)
        self.assertEqual(report['snapshot_first_kind'],'absent')
        self.assertEqual(report['snapshot_second_kind'],'unknown')
        self.assertEqual(report['generation_before'],7)
        self.assertEqual(report['generation_after'],7)
        self.assertNotIn('PRIVATE_SENTINEL',str(report))
        self.assertNotIn('private-rule',str(report))
        with mock.patch.object(p,'guard_lock',side_effect=lambda **_:contextlib.nullcontext()), \
             mock.patch.object(p,'link_identities',return_value=frozenset()), \
             mock.patch.object(p,'get_generation',return_value=7), \
             mock.patch.object(p,'state',return_value=(b'',{'armed':'1','uplink':'eth0'})), \
             mock.patch.object(p,'assessment_options',return_value={}), \
             mock.patch.object(p,'assess_foreign_policy',side_effect=error)as read, \
             mock.patch.object(p.time,'sleep')as pause:
            with self.assertRaises(p.PolicySnapshotChanged):p.stable_assessment(None)
            read.assert_called_once();pause.assert_not_called()

    def test_prejournal_guardian_admits_only_trace_with_no_client_candidate(self):
        import os,re,tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            actor=SimpleNamespace(JOURNAL=Path(tmp)/'pending.json',
                PRIVATE=re.compile(r'aegis-auto@[a-f0-9]{64}\.service'))
            read,write=os.pipe()
            try:
                with mock.patch.object(p,'STATE',Path(tmp)/'guard.conf'):
                    context=p._borrow_context(actor,'aegis-auto-guardian.service',{},read,False)
                    self.assertTrue(context['witness_only'])
                    self.assertIsNone(context['private_unit'])
                    try:
                        with mock.patch.object(p,'_BORROW_CONTEXT',context), \
                             mock.patch.object(p,'actor_module',return_value=actor):
                            self.assertEqual(p.assessment_options({}),{'allow_active_trace':True})
                    finally:os.close(context['actor_pidfd'])
                    watchdog=p._borrow_context(actor,'aegis-auto-guardian-watchdog.service',{},read,False)
                    self.assertTrue(watchdog['witness_only'])
                    self.assertIsNone(watchdog['private_unit'])
                    os.close(watchdog['actor_pidfd'])
            finally:os.close(read);os.close(write)

    def test_prejournal_trace_refuses_client_binding_and_dangling_journal(self):
        import os,re,tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)/'guard.conf';binding=Path(str(state)+'.client-binding')
            actor=SimpleNamespace(JOURNAL=Path(tmp)/'pending.json',
                PRIVATE=re.compile(r'aegis-auto@[a-f0-9]{64}\.service'))
            read,write=os.pipe()
            try:
                with mock.patch.object(p,'STATE',state), \
                     mock.patch.object(p,'trusted_read',side_effect=lambda path,*_:Path(path).read_bytes()):
                    for dangling in (False,True):
                        if dangling:binding.symlink_to(Path(tmp)/'absent')
                        else:binding.write_bytes(b'client')
                        with self.assertRaises(ValueError):
                            p._borrow_context(actor,'aegis-auto-guardian.service',{},read,False)
                        with mock.patch.object(p,'_BORROW_CONTEXT',{'witness_only':True}), \
                             mock.patch.object(p,'actor_module',return_value=actor), \
                             self.assertRaises(ValueError):p.assessment_options({})
                        binding.unlink()
                    actor.JOURNAL.symlink_to(Path(tmp)/'missing')
                    with self.assertRaises(OSError):
                        p._borrow_context(actor,'aegis-auto-guardian.service',{},read,False)
            finally:os.close(read);os.close(write)

    def test_prejournal_promotion_requires_current_boot_and_typed_private_unit(self):
        import json,re,tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            actor=SimpleNamespace(JOURNAL=Path(tmp)/'pending.json',
                PRIVATE=re.compile(r'aegis-auto@[a-f0-9]{64}\.service'))
            unit='aegis-auto@'+'a'*64+'.service'
            context={'witness_only':True,'private_unit':None}
            with mock.patch.object(p,'_BORROW_CONTEXT',context), \
                 mock.patch.object(p,'actor_module',return_value=actor), \
                 mock.patch.object(p,'trusted_read',side_effect=lambda path,*_:Path(path).read_bytes()), \
                 mock.patch.object(Path,'read_text',return_value='current-boot'), \
                 mock.patch.object(p,'state',return_value=(b'guard',{'manager':'systemd-networkd.service'})), \
                 mock.patch.object(p,'run',return_value=b'ActiveState=inactive\nControlGroup=\n'):
                for boot,private in [('old-boot',unit),('current-boot','foreign.service')]:
                    actor.JOURNAL.write_text(json.dumps({'boot_id':boot,'private_unit':private}))
                    with self.assertRaises(ValueError):p.assessment_options({'manager':'systemd-networkd.service'})
                    self.assertTrue(context['witness_only'])
                actor.JOURNAL.write_text(json.dumps({'boot_id':'current-boot','private_unit':unit}))
                options=p.assessment_options({'manager':'systemd-networkd.service'})
                self.assertTrue(options['allow_active_trace'])
                self.assertNotIn('witness_only',context)
                self.assertEqual(context['private_unit'],unit)
                self.assertTrue(all(pair['client']is None for pair in options['binding_candidates']))

    def drive(self,kind):
        clock=[0.0];created=[];checks=[];binds=[]
        class Socket:
            def __init__(self,*_):created.append(self)
            def bind(self,a):binds.append((self,a))
            def recvmsg(self,_):
                if kind=='enobufs':raise OSError(errno.ENOBUFS,'dropped')
                if kind=='socket_error':raise OSError(errno.EIO,'failed')
                if kind=='truncated':return b'event',[],socket.MSG_TRUNC,None
                if kind=='empty':return b'',[],0,None
                return b'event',[],0,None
        def select(read,*args):
            timeout=args[-1]
            if not checks:return [],[],[]
            if kind in ('periodic','budget'):
                clock[0]+=timeout
                return [],[],[]
            clock[0]+=min(timeout,0.005)
            return [created[0]],[],[]
        def state():
            if kind=='budget':
                armed='0' if clock[0]>=120 else '1'
            else:
                armed='0' if len(checks)>=3 else '1'
            return b'',{'armed':armed,'uplink':'eth0'}
        def assess(*a,**k):
            self.assertEqual(len(binds),3,'all subscriptions must precede snapshot')
            self.assertIs(k.get('require_guard'),True,'missing guard must not be admitted')
            self.assertIs(k.get('allow_stopped_local_display_transition'),True,
                          'only the guarded monitor may request the stopped display proof')
            checks.append(clock[0]);return {'foreign_projection_sha256':'a'*64}
        with mock.patch.object(p.socket,'AF_NETLINK',16,create=True),\
             mock.patch.object(p.socket,'SOCK_NONBLOCK',0x800,create=True),\
             mock.patch.object(p.os,'geteuid',return_value=0),\
             mock.patch.object(p.socket,'socket',side_effect=Socket),\
             mock.patch.object(p.select,'select',side_effect=select),\
             mock.patch.object(p.time,'monotonic',side_effect=lambda:clock[0]),\
             mock.patch.object(p,'guard_lock',side_effect=lambda **_kwargs:contextlib.nullcontext()),\
             mock.patch.object(p,'get_generation',return_value='g'),\
             mock.patch.object(p,'state',side_effect=state),\
             mock.patch.object(p,'assess_foreign_policy',side_effect=assess),\
             mock.patch.object(p,'_open_policy_inotify',return_value=99,create=True),\
             mock.patch.object(p,'_open_mount_watch',return_value=100,create=True),\
             mock.patch.object(p.os,'close'),\
             mock.patch.object(p,'_quiet_snapshot',return_value={},create=True),\
             mock.patch.object(p,'cgroup_members'):
            p.monitor()
        return checks

    def test_leading_edge_storm_cannot_postpone_snapshot(self):
        checks=self.drive('storm')
        self.assertEqual(checks[0],0)
        self.assertLessEqual(checks[1],0.106)
        self.assertLessEqual(checks[2]-checks[1],0.106)

    def test_enobufs_forces_immediate_full_assessment(self):
        self.assertLessEqual(self.drive('enobufs')[1],0.005)

    def test_other_socket_errors_also_force_assessment(self):
        self.assertLessEqual(self.drive('socket_error')[1],0.005)

    def test_truncated_or_empty_socket_event_forces_immediate_assessment(self):
        for kind in ('truncated','empty'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive(kind)[1],0.005)

    def test_no_events_full_poll_every_thirty_seconds(self):
        # Silence still polls. The period is the backstop, not the 100ms edge.
        self.assertEqual(p.POLL_SECONDS,1.0)
        self.assertEqual(p.MAX_DEBOUNCE,0.100)
        self.assertEqual(p.IDLE_POLL_SECONDS,30.0)
        self.assertEqual(self.drive('periodic'),[0.0,p.IDLE_POLL_SECONDS,2*p.IDLE_POLL_SECONDS])

    def test_silent_wake_count_over_fake_interval(self):
        # 120s of silence on a fake clock: four assessments, not one per second.
        checks=self.drive('budget')
        self.assertEqual(checks,[i*p.IDLE_POLL_SECONDS for i in range(4)])
        self.assertLessEqual(len(checks)/120.0,1/20)
        # A full assessment measured near 90ms stays under 0.5% of a core.
        self.assertLessEqual(0.090/p.IDLE_POLL_SECONDS,0.005)

    def drive_tripwire(self, kind):
        clock=[0.0];checks=[];created=[];delivered=[False]
        with tempfile.TemporaryDirectory() as tmp:
            members=Path(tmp)/'cgroup.procs';members.write_text('42\n')
            (Path(tmp)/'cgroup.stat').write_text('nr_descendants 0\nnr_dying_descendants 0\n')
            files=tuple(Path(tmp)/name for name in ('v4','v6','ip','ip6','arp'))
            for path in files:path.write_text('0\n')
            class Socket:
                def __init__(self,*_):created.append(self)
                def bind(self,_):pass
            def select(read,*args):
                timeout=args[-1]
                if checks and (kind=='mount_storm' or kind=='mount' and not delivered[0]):
                    self.assertNotIn(100,read,'mountinfo must not busy-loop on readable')
                    self.assertEqual(args[-2],[100])
                    clock[0]+=min(timeout,0.01);delivered[0]=True
                    return [],[],[100]
                if checks and (kind=='inotify_storm' or
                               kind in ('inotify','overflow','watch_lost','watch_restored') and not delivered[0]):
                    self.assertIn(99,read,'inotify must participate in select')
                    clock[0]+=min(timeout,0.01);delivered[0]=True
                    return [99],[],[]
                clock[0]+=timeout
                if kind=='cgroup' and clock[0]>=0.01:members.write_text('42\n666\n')
                if kind=='forwarding' and clock[0]>=0.01:files[0].write_text('1\n')
                if kind=='file_lost' and clock[0]>=0.01:files[0].unlink(missing_ok=True)
                if kind=='legacy' and clock[0]>=0.01:files[2].write_text('filter\n')
                if kind=='descendant' and clock[0]>=0.01:
                    (Path(tmp)/'cgroup.stat').write_text('nr_descendants 1\n')
                return [],[],[]
            def assess(_gen,baseline):
                self.assertTrue(opened[0],'inotify subscription must precede snapshot')
                if kind in ('mount','mount_storm','watch_restored') and delivered[0]:
                    self.assertEqual(opened[0],2,'replace blind watches before the proof')
                checks.append(clock[0])
                baseline['cgroup']=(members,frozenset(((42,100),)))
                if kind=='cgroup_race':members.write_text('42\n666\n')
                limit=4 if kind in ('watch_lost','watch_restored') else 2
                return {'foreign_projection_sha256':'a'*64} if len(checks)<limit else None
            def bpf():
                if kind=='unsupported':raise OSError(errno.EINVAL,'unsupported')
                if kind=='input_lost' and checks:raise OSError(errno.EIO,'input lost')
                if kind=='candidate_none' and not checks:raise OSError(errno.EIO,'initial input unavailable')
                if kind=='bpf_race':return (7,1) if checks else (0,0)
                if kind=='bpf_cycle':return (2,9) if clock[0]>=0.01 else (1,9)
                return (7,1) if kind=='bpf' and clock[0]>=0.01 else (0,0)
            def legacy(_files):
                if kind=='legacy_budget':raise ValueError('legacy hash budget')
                return ('changed',) if kind=='legacy_rule' and clock[0]>=0.01 else ()
            opened=[0]
            def open_watch():
                if opened[0] and kind=='watch_lost':raise OSError(errno.ENOENT,'watch not restored')
                opened[0]+=1
                if kind=='no_inotify':raise OSError(errno.ENOSYS,'unsupported')
                return 99 if opened[0]==1 else 101
            mask={'overflow':0x4000,'watch_lost':0x8000,'watch_restored':0x8000}.get(kind,0x100)
            with mock.patch.object(p.socket,'AF_NETLINK',16,create=True), \
                 mock.patch.object(p.socket,'SOCK_NONBLOCK',0x800,create=True), \
                 mock.patch.object(p.os,'geteuid',return_value=0), \
                 mock.patch.object(p.socket,'socket',side_effect=Socket), \
                 mock.patch.object(p.select,'select',side_effect=select), \
                 mock.patch.object(p.time,'monotonic',side_effect=lambda:clock[0]), \
                 mock.patch.object(p,'stable_assessment',side_effect=assess), \
                 mock.patch.object(p,'_open_policy_inotify',side_effect=open_watch,create=True), \
                 mock.patch.object(p,'_open_mount_watch',return_value=100,create=True), \
                 mock.patch.object(p,'_ack_mount_watch',create=True), \
                 mock.patch.object(p,'_process_identity',side_effect=lambda pid:(1,200 if kind=='pid_reuse' and clock[0]>=0.01 else 100),create=True), \
                 mock.patch.object(p,'_bpf_interface_inventory',side_effect=lambda:('attached',) if kind=='prog_attach' and clock[0]>=0.01 else (),create=True), \
                 mock.patch.object(p,'_legacy_inventory',side_effect=legacy,create=True), \
                 mock.patch.object(p.os,'read',return_value=struct.pack('iIII',1,mask,0,0)), \
                 mock.patch.object(p.os,'close'), \
                 mock.patch.object(p,'QUIET_FILES',files,create=True), \
                 mock.patch.object(p,'_bpf_link_inventory',side_effect=bpf,create=True), \
                 mock.patch.object(p.subprocess,'Popen',side_effect=AssertionError('tripwire fork/exec')), \
                 mock.patch.object(p.subprocess,'run',side_effect=AssertionError('tripwire subprocess')):
                p.monitor()
        return checks

    def test_cgroup_tripwire_assesses_within_one_second_plus_debounce(self):
        self.assertLessEqual(self.drive_tripwire('cgroup')[1],1.1)

    def test_linkless_attach_descendant_pid_reuse_and_existing_legacy_rule(self):
        for kind in ('prog_attach','descendant','pid_reuse','legacy_rule'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive_tripwire(kind)[1],1.1)

    def test_lost_good_input_assesses_immediately_not_only_candidate_none_fallback(self):
        self.assertEqual(self.drive_tripwire('input_lost')[1],1.0)
        self.assertEqual(self.drive_tripwire('file_lost')[1],1.0)
        self.assertEqual(self.drive_tripwire('candidate_none')[1],1.0)

    def test_watch_lost_retains_one_hz_backstop_after_immediate_proof(self):
        for kind in ('watch_lost','watch_restored'):
            with self.subTest(kind=kind):
                checks=self.drive_tripwire(kind)
                self.assertEqual(len(checks),4)
                for before,after in zip(checks[1:],checks[2:]):self.assertLessEqual(after-before,1.0)

    def test_mount_changes_coalesce_on_leading_edge_and_replace_blinded_watches(self):
        for kind in ('mount','mount_storm'):
            with self.subTest(kind=kind):
                when=self.drive_tripwire(kind)[1]
                self.assertGreaterEqual(when,0.1)
                self.assertLessEqual(when,0.111)

    def test_bpf_middle_id_change_with_same_max_and_count_is_not_silence(self):
        self.assertLessEqual(self.drive_tripwire('bpf_cycle')[1],1.1)

    def test_new_bpf_link_tripwire_assesses_within_one_second_plus_debounce(self):
        self.assertLessEqual(self.drive_tripwire('bpf')[1],1.1)

    def test_forwarding_and_legacy_tripwires(self):
        for kind in ('forwarding','legacy'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive_tripwire(kind)[1],1.1)

    def test_inotify_event_uses_debounce(self):
        self.assertLessEqual(self.drive_tripwire('inotify')[1],0.111)

    def test_inotify_storm_cannot_postpone_leading_edge(self):
        self.assertLessEqual(self.drive_tripwire('inotify_storm')[1],0.111)

    def test_inotify_overflow_and_lost_watch_assess_immediately(self):
        for kind in ('overflow','watch_lost'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive_tripwire(kind)[1],0.01)

    def test_unsupported_tripwire_falls_back_to_one_hz_full_assessment(self):
        for kind in ('unsupported','no_inotify','legacy_budget'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive_tripwire(kind)[1],1.0)

    def test_quiet_tripwire_without_fork_exec_keeps_thirty_second_backstop(self):
        self.assertEqual(self.drive_tripwire('quiet'),[0.0,30.0])

    def test_mutation_during_proof_is_not_hidden_by_post_proof_sample(self):
        for kind in ('cgroup_race','bpf_race'):
            with self.subTest(kind=kind):self.assertLessEqual(self.drive_tripwire(kind)[1],1.1)

    def test_bpf_link_inventory_uses_syscalls_without_subprocess(self):
        # Linux v6.6 include/uapi/linux/bpf.h: union bpf_attr anonymous
        # GET_*_ID struct: start_id byte 0, next_id byte 4, open_flags byte 8.
        # Independent byte offsets, not the implementation's packing format.
        def syscall(number,command,attribute,size):
            self.assertEqual(number.value,321)
            self.assertEqual(size.value,256)
            address=ctypes.cast(attribute,ctypes.c_void_p).value
            if command.value==30:return 77
            if command.value==15:
                info_address=int.from_bytes(ctypes.string_at(address+8,8),sys.byteorder)
                ctypes.memmove(info_address,(2).to_bytes(4,sys.byteorder),4)
                return 0
            self.assertEqual(command.value,31)
            self.assertEqual(ctypes.string_at(address+8,4),b'\0'*4)
            current=int.from_bytes(ctypes.string_at(address,4),sys.byteorder)
            if current==9:
                ctypes.set_errno(errno.ENOENT)
                return -1
            ctypes.memmove(address+4,(3 if current==0 else 9).to_bytes(4,sys.byteorder),4)
            return 0
        with mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
             mock.patch.object(p,'_LIBC',mock.Mock(syscall=syscall),create=True), \
             mock.patch.object(p.os,'close'), \
             mock.patch.object(p.subprocess,'Popen',side_effect=AssertionError('fork/exec')), \
             mock.patch.object(p.subprocess,'run',side_effect=AssertionError('subprocess')):
            self.assertEqual(p._bpf_link_inventory(),(3,9))

    def test_bpf_link_inventory_does_not_treat_denied_or_unsupported_as_empty(self):
        for error in (errno.EPERM,errno.EINVAL,errno.ENOSYS):
            def syscall(*_):
                ctypes.set_errno(error)
                return -1
            with self.subTest(error=error), \
                 mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='aarch64')), \
                  mock.patch.object(p,'_LIBC',mock.Mock(syscall=syscall),create=True), \
                  self.assertRaises(OSError):p._bpf_link_inventory()

    def test_bpf_fd_enoent_restarts_inventory_and_remains_bounded(self):
        for persistent in (False,True):
            starts=[];opens=[]
            def call(command,raw):
                if command==31:
                    current=struct.unpack_from('=I',raw)[0];starts.append(current)
                    if current:raise OSError(errno.ENOENT,'end')
                    return 0,struct.pack('=III',0,3 if len(opens)==0 or persistent else 9,0)
                if command==30:
                    opens.append(struct.unpack_from('=I',raw)[0])
                    if len(opens)==1 or persistent:raise OSError(errno.ENOENT,'link gone')
                    return 77,b''
                self.assertEqual(command,15)
                info=struct.unpack_from('=Q',raw,8)[0]
                ctypes.memmove(info,struct.pack('=I',2),4)
                return 0,struct.pack('=II',77,256)
            with self.subTest(persistent=persistent),mock.patch.object(p,'_bpf_call',side_effect=call), \
                 scoped_mock(p,'os','close') as close:
                if persistent:
                    with self.assertRaises(OSError):p._bpf_link_inventory()
                    self.assertEqual(len(opens),3)
                    close.assert_not_called()
                else:
                    self.assertEqual(p._bpf_link_inventory(),(9,))
                    self.assertEqual(starts,[0,0,9])
                    close.assert_called_once_with(77)

    def test_inotify_subscribes_all_directories_and_cleans_partial_failure(self):
        libc=mock.Mock()
        libc.inotify_init1.return_value=99
        libc.inotify_add_watch.return_value=1
        with mock.patch.object(p,'_LIBC',libc,create=True), \
             scoped_mock(p,'os','close') as close, \
             mock.patch.object(p.subprocess,'Popen',side_effect=AssertionError('fork/exec')):
            self.assertEqual(p._open_policy_inotify(),99)
            self.assertEqual([call.args[1] for call in libc.inotify_add_watch.call_args_list],
                              [os.fsencode(path) for path in p.POLICY_WATCH_DIRS])
            for call in libc.inotify_add_watch.call_args_list:
                self.assertEqual(call.args[2],0x03000fce)
                self.assertFalse(call.args[2] & (0x1|0x10|0x20), 'read/open/close-nowrite wake loop')
            close.assert_not_called()
            libc.inotify_add_watch.side_effect=[1,-1]
            ctypes.set_errno(errno.ENOENT)
            with self.assertRaises(OSError):p._open_policy_inotify()
            close.assert_called_once_with(99)

    def test_inotify_truncation_is_not_silence(self):
        for data in (b'',b'x',struct.pack('=iIII',1,0x100,0,8)):
            with self.subTest(data=data),mock.patch.object(p.os,'read',return_value=data), \
                  self.assertRaises(ValueError):p._read_policy_inotify(99)

    def test_mount_watch_opens_and_primes_before_select_or_closes_on_failure(self):
        with mock.patch.object(p.os,'open',return_value=100) as opened, \
             mock.patch.object(p,'_ack_mount_watch',create=True) as ack, \
             scoped_mock(p,'os','close') as close:
            self.assertEqual(p._open_mount_watch(),100)
            opened.assert_called_once_with(Path('/proc/self/mountinfo'),os.O_RDONLY|os.O_CLOEXEC)
            ack.assert_called_once_with(100)
            close.assert_not_called()
            ack.side_effect=OSError(errno.EIO,'mount read failed')
            with self.assertRaises(OSError):p._open_mount_watch()
            close.assert_called_once_with(100)

    def test_mount_watch_ack_seeks_and_reads_bounded_nonempty_table(self):
        with mock.patch.object(p.os,'lseek') as seek, \
             mock.patch.object(p.os,'read',side_effect=[b'mount table\n',b'']) as read:
            p._ack_mount_watch(100)
            seek.assert_called_once_with(100,0,os.SEEK_SET)
            self.assertEqual(read.call_count,2)
        with mock.patch.object(p.os,'lseek'),mock.patch.object(p.os,'read',return_value=b''):
            with self.assertRaisesRegex(ValueError,'mount inventory empty'):p._ack_mount_watch(100)

    def test_cgroup_members_returns_only_the_proven_membership(self):
        path='system.slice/aegis-client.service'
        binding={'path':path,'invocation':'a'*32}
        facts=('MainPID=42\nControlPID=0\nControlGroup=/'+path+'\nInvocationID='+'a'*32+
               '\nActiveState=active\nSubState=running\n').encode()
        unexpected=[False]
        def read(leaf,*_args,**_kwargs):
            if str(leaf).endswith('/cgroup.stat'):return 'nr_descendants 0\n'
            if str(leaf).endswith('/cgroup.procs'):
                return '42 43 666' if unexpected[0] else '42 43'
            if str(leaf).startswith('/proc/'):
                pid=int(leaf.parent.name)
                parent=42 if pid==43 else 1
                return f'{pid} (client (name)) S {parent} '+'0 '*17+'100 0'
            raise AssertionError(str(leaf))
        with mock.patch.object(p,'_BORROW_CONTEXT',{'verified_client_binding':binding,'private_main_pid':42}), \
             mock.patch.object(p,'run',return_value=facts),mock.patch.object(Path,'read_text',read):
            self.assertEqual(p.cgroup_members(),
                              (Path('/sys/fs/cgroup')/path/'cgroup.procs',frozenset(((42,100),(43,100)))))
            unexpected[0]=True
            with self.assertRaisesRegex(ValueError,'unexpected client cgroup process'):p.cgroup_members()

    def test_cgroup_descendants_refused_in_full_proof(self):
        binding={'path':'system.slice/aegis-client.service','invocation':'a'*32}
        facts=('MainPID=42\nControlPID=0\nControlGroup=/'+binding['path']+
               '\nInvocationID='+'a'*32+'\n').encode()
        with mock.patch.object(p,'_BORROW_CONTEXT',{'verified_client_binding':binding,'private_main_pid':42}), \
             mock.patch.object(p,'run',return_value=facts), \
             mock.patch.object(Path,'read_text',lambda leaf: 'nr_descendants 1\n' if leaf.name=='cgroup.stat' else '42'), \
             mock.patch.object(p,'_process_identity',return_value=(1,100),create=True):
            with self.assertRaisesRegex(ValueError,'client cgroup descendants'):p.cgroup_members()

    def test_cgroup_stat_enoent_drops_even_main_and_control_but_not_other_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'cgroup.procs';path.write_text('42 43 44')
            path.with_name('cgroup.stat').write_text('nr_descendants 0\n')
            def identity(pid):
                if pid in (42,43):raise FileNotFoundError(errno.ENOENT,'exited')
                return 42,100
            with mock.patch.object(p,'_process_identity',side_effect=identity):
                self.assertEqual(p._cgroup_processes(path),{44:(42,100)})
            with mock.patch.object(p,'_process_identity',side_effect=PermissionError(errno.EACCES,'denied')):
                with self.assertRaises(PermissionError):p._cgroup_processes(path)

    def test_cgroup_member_reaped_between_stat_open_and_read_is_an_exit_not_drift(self):
        # CHG-2026-11-14-36 (N1g reboot 2): a cgroup member reaped after
        # /proc/PID/stat was opened makes read() fail ESRCH, not ENOENT. The
        # monitor revoked at _process_identity's read (source monitor line
        # 1760 on 08bb6652) during an ordinary boot-time client start.
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'cgroup.procs';path.write_text('42 43 44')
            path.with_name('cgroup.stat').write_text('nr_descendants 0\n')
            def identity(pid):
                if pid==42:raise ProcessLookupError(errno.ESRCH,'No such process')
                if pid==43:raise FileNotFoundError(errno.ENOENT,'exited')
                return 42,100
            with mock.patch.object(p,'_process_identity',side_effect=identity):
                self.assertEqual(p._cgroup_processes(path),{44:(42,100)})
            for error in (PermissionError(errno.EACCES,'denied'),OSError(errno.EIO,'io'),
                          ValueError('client process stat malformed')):
                with self.subTest(error=type(error).__name__), \
                     mock.patch.object(p,'_process_identity',side_effect=error):
                    with self.assertRaises(type(error)):p._cgroup_processes(path)

    @unittest.skipUnless(sys.platform=='linux','real /proc stat semantics')
    def test_real_proc_stat_read_after_reap_is_dropped_by_cgroup_scan(self):
        # Real kernel: open the child's stat, reap the child, then read.
        child=subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(30)'])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'cgroup.procs';path.write_text(f'{os.getpid()} {child.pid}')
            path.with_name('cgroup.stat').write_text('nr_descendants 0\n')
            original_read=Path.read_text
            def read(leaf,*args,**kwargs):
                if leaf.name=='stat' and leaf.parent.name==str(child.pid):
                    fd=os.open(leaf,os.O_RDONLY)
                    try:
                        child.kill();child.wait(timeout=5)
                        return os.read(fd,4096).decode()
                    finally:os.close(fd)
                return original_read(leaf,*args,**kwargs)
            try:
                with mock.patch.object(Path,'read_text',read):
                    members=p._cgroup_processes(path)
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=5)
        self.assertEqual(set(members),{os.getpid()})

    def test_real_child_turnover_during_proof_does_not_revoke_but_foreign_does(self):
        # Real subprocess lifetime, with a synthetic cgroup/PID1 publication.
        # On Linux use real /proc stat; macOS supplies only that absent UAPI.
        for kind in ('exit_stat','exit_facts','fork_facts','foreign'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
                main=os.getpid();children=[];calls=[0];clock=[0.0];checks=[]
                path='system.slice/aegis-client.service'
                procs=Path(tmp)/'cgroup.procs'
                procs.with_name('cgroup.stat').write_text('nr_descendants 0\n')
                def spawn():
                    child=subprocess.Popen([sys.executable,'-I','-B','-c','import sys; sys.stdin.buffer.read()'],stdin=subprocess.PIPE)
                    children.append(child)
                    return child
                def cleanup():
                    for child in children:
                        if child.poll() is None:child.terminate()
                        child.wait(timeout=5);child.stdin.close()
                stack.callback(cleanup)
                child=spawn();procs.write_text(f'{main} {child.pid}')
                original_read=Path.read_text
                def read(leaf,*args,**kwargs):
                    if str(leaf)=='/sys/fs/cgroup/'+path+'/cgroup.procs':return procs.read_text()
                    if str(leaf)=='/sys/fs/cgroup/'+path+'/cgroup.stat':return 'nr_descendants 0\n'
                    if leaf.name=='stat' and leaf.parent.name.isdecimal():
                        pid=int(leaf.parent.name)
                        if pid==child.pid and kind=='exit_stat':
                            child.stdin.close();child.wait(timeout=5)
                            raise FileNotFoundError(errno.ENOENT,'exited before stat')
                        if sys.platform!='linux' or kind=='foreign' and pid==child.pid:
                            parent=1 if pid==main or kind=='foreign' else main
                            return f'{pid} (child) S {parent} '+'0 '*17+'100 0'
                    return original_read(leaf,*args,**kwargs)
                facts=(f'MainPID={main}\nControlPID=0\nControlGroup=/{path}\nInvocationID='+
                       'a'*32+'\nActiveState=active\nSubState=running\n').encode()
                def run(*_):
                    calls[0]+=1
                    if calls[0]==2:
                        if kind=='exit_facts':
                            child.stdin.close();child.wait(timeout=5);procs.write_text(str(main))
                        elif kind=='fork_facts':procs.write_text(f'{main} {child.pid} {spawn().pid}')
                    return facts
                def select(*args):
                    clock[0]+=args[-1]
                    self.assertLess(len(checks),3,'monitor must terminate')
                    return [],[],[]
                def assess(*_,**__):checks.append(True);return {'foreign_projection_sha256':'a'*64}
                binding=Path(str(p.STATE)+'.client-binding')
                original_exists=Path.exists
                patches=(
                    mock.patch.object(p,'_BORROW_CONTEXT',None),
                    mock.patch.object(Path,'exists',lambda leaf:True if leaf==binding else original_exists(leaf)),
                    mock.patch.object(p,'trusted_read',return_value=p.json.dumps({'path':path,'invocation':'a'*32}).encode()),
                    mock.patch.object(Path,'read_text',read),mock.patch.object(p,'run',side_effect=run),
                    mock.patch.object(p,'guard_lock',side_effect=lambda **_:contextlib.nullcontext()),
                    mock.patch.object(p,'link_identities',return_value=frozenset()),
                    mock.patch.object(p,'get_generation',return_value=7),
                    mock.patch.object(p,'state',side_effect=lambda:(b'',{'armed':'0' if checks else '1','uplink':'eth0'})),
                    mock.patch.object(p,'assessment_options',return_value={}),
                    mock.patch.object(p,'assess_foreign_policy',side_effect=assess),
                    mock.patch.object(p,'_quiet_snapshot',return_value={}),
                    mock.patch.object(p.select,'select',side_effect=select),
                    mock.patch.object(p.time,'monotonic',side_effect=lambda:clock[0]),
                    mock.patch.object(p,'shutdown_freeze',return_value=('ordinary',False)))
                for patch in patches:stack.enter_context(patch)
                revoke=stack.enter_context(mock.patch.object(p,'revoke'))
                p._monitor_events(object(),object(),None,[99],100)
                if kind=='foreign':revoke.assert_called_once_with(leak_possible=True)
                else:revoke.assert_not_called()

    def _drive_admitted_proofs(self, proofs):
        import io
        clock = [0.0]
        pending = list(proofs)
        def select(*args):
            clock[0] += args[-1]
            return [], [], []
        def assess(*_args, **_kwargs):
            value = pending.pop(0)
            if isinstance(value, BaseException):
                raise value
            return value
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
             mock.patch.object(p.select, 'select', side_effect=select), \
             mock.patch.object(p.time, 'monotonic', side_effect=lambda: clock[0]), \
             mock.patch.object(p, 'stable_assessment', side_effect=assess), \
             mock.patch.object(p, '_quiet_snapshot', return_value=None), \
             mock.patch.object(p, 'shutdown_freeze', return_value=('ordinary', False)), \
             mock.patch.object(p, 'publish_drift'), \
             mock.patch.object(p, 'refusal_coordinates', return_value={'event': 'refused'}), \
             mock.patch.object(p, 'revoke') as revoke:
            p._monitor_events(object(), object(), None, [99], 100)
        return revoke, stdout.getvalue()

    def test_admitted_projection_change_is_recorded_without_revoke(self):
        base = {'schema': 'aegis_foreign_policy_v1', 'class': 'filter_only',
                'backend': 'nf_tables', 'foreign_projection_sha256': 'a' * 64,
                'ufw_class': 'absent', 'ufw_integrity_sha256': 'b' * 64,
                'ufw_enabled': False}
        changed = dict(base, foreign_projection_sha256='c' * 64, ufw_enabled=True)
        revoke, out = self._drive_admitted_proofs([base, changed, None])
        revoke.assert_not_called()
        self.assertIn('safe_foreign_policy_drift', out)
        self.assertIn('c' * 64, out)

    def test_ufw_enabled_alone_is_not_a_projection_change(self):
        base = {'schema': 'aegis_foreign_policy_v1', 'class': 'filter_only',
                'backend': 'nf_tables', 'foreign_projection_sha256': 'a' * 64,
                'ufw_class': 'reviewed_nf_tables', 'ufw_integrity_sha256': 'b' * 64,
                'ufw_enabled': False}
        revoke, out = self._drive_admitted_proofs([base, dict(base, ufw_enabled=True), None])
        revoke.assert_not_called()
        self.assertNotIn('safe_foreign_policy_drift', out)
        self.assertNotIn('foreign policy projection changed', out)

    def test_unacceptable_foreign_change_still_revokes(self):
        base = {'schema': 'aegis_foreign_policy_v1', 'class': 'filter_only',
                'backend': 'nf_tables', 'foreign_projection_sha256': 'a' * 64,
                'ufw_class': 'absent', 'ufw_integrity_sha256': 'b' * 64,
                'ufw_enabled': False}
        revoke, _out = self._drive_admitted_proofs([
            base, p.ForeignPolicyRefused('non-filter foreign chain')])
        revoke.assert_called_once_with(leak_possible=True)

    def test_process_identity_uses_field_22_after_last_parenthesis(self):
        with mock.patch.object(Path,'read_text',return_value='42 (a ) tricky (name)) S 7 '+'0 '*17+'123456 9'):
            self.assertEqual(p._process_identity(42),(7,123456))

    def test_interface_query_covers_linkless_tcx_and_netkit(self):
        calls=[];attached=[False]
        def syscall(number,command,attribute,size):
            self.assertEqual(command.value,16)
            self.assertEqual(size.value,256)
            address=ctypes.cast(attribute,ctypes.c_void_p).value
            index=int.from_bytes(ctypes.string_at(address,4),sys.byteorder)
            attach=int.from_bytes(ctypes.string_at(address+4,4),sys.byteorder)
            calls.append((index,attach))
            if attached[0] and (index,attach)==(1,47):
                ctypes.memmove(address+24,(1).to_bytes(4,sys.byteorder),4)
            return 0
        with mock.patch.object(p,'state',return_value=(b'',{'uplink':'eth0'})), \
             mock.patch.object(p,'link_identities',return_value=frozenset(((1,'lo'),(2,'eth0'),(3,'aegis-tun0')))), \
             mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
             mock.patch.object(p,'_LIBC',mock.Mock(syscall=syscall),create=True):
            p._bpf_interface_inventory()
            self.assertEqual(set(calls),{(i,a) for i in (1,2,3) for a in (37,46,47,54,55)})
            self.assertEqual(len(calls),15)
            attached[0]=True
            with self.assertRaisesRegex(ValueError,'BPF program attached'):p._bpf_interface_inventory()

    def test_interface_query_only_treats_reviewed_errors_as_unsupported(self):
        for error in (errno.EPERM,errno.EACCES,errno.ENODEV,errno.ENOSYS,errno.ENXIO,
                      errno.EINVAL,errno.EOPNOTSUPP):
            def call(command,raw):
                attach=struct.unpack_from('=I',raw,4)[0]
                # ENXIO is permitted only for netkit, never TCX/XDP.
                if error==errno.ENXIO and attach in (54,55):return 0,b'\0'*256
                raise OSError(error,'query failure')
            with self.subTest(error=error), \
                 mock.patch.object(p,'state',return_value=(b'',{'uplink':'eth0'})), \
                 mock.patch.object(p,'link_identities',return_value=frozenset(((1,'lo'),(2,'eth0')))), \
                 mock.patch.object(p,'_bpf_call',side_effect=call,create=True):
                if error in (errno.EINVAL,errno.EOPNOTSUPP):p._bpf_interface_inventory()
                else:
                    with self.assertRaises(OSError):p._bpf_interface_inventory()
        def non_netkit(command,raw):
            if struct.unpack_from('=I',raw,4)[0] in (54,55):raise OSError(errno.ENXIO,'not netkit')
            return 0,b'\0'*256
        with mock.patch.object(p,'state',return_value=(b'',{'uplink':'eth0'})), \
             mock.patch.object(p,'link_identities',return_value=frozenset(((1,'lo'),(2,'eth0')))), \
             mock.patch.object(p,'_bpf_call',side_effect=non_netkit):
            self.assertEqual(sum(row[2]=='unsupported' for row in p._bpf_interface_inventory()),4)

    def test_forbidden_link_types_alarm_without_comparison_baseline_and_close_fd(self):
        for link_type in (6,10,11,13):
            def syscall(number,command,attribute,size):
                address=ctypes.cast(attribute,ctypes.c_void_p).value
                if command.value==31:
                    ctypes.memmove(address+4,(3).to_bytes(4,sys.byteorder),4)
                    return 0
                if command.value==30:return 77
                self.assertEqual(command.value,15)
                info=int.from_bytes(ctypes.string_at(address+8,8),sys.byteorder)
                ctypes.memmove(info,link_type.to_bytes(4,sys.byteorder),4)
                return 0
            with self.subTest(link_type=link_type), \
                 mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
                 mock.patch.object(p,'_LIBC',mock.Mock(syscall=syscall),create=True), \
                 scoped_mock(p,'os','close') as close:
                with self.assertRaisesRegex(ValueError,'BPF link'):p._bpf_link_inventory()
                close.assert_called_once_with(77)

    def test_legacy_existing_table_same_size_replacement_but_not_counters_alarms(self):
        # Linux v6.6 UAPI ip_tables.h / ip6_tables.h and x_tables.h:
        # getinfo num_entries/size at 76/80; entrytable at 40 (u64 alignment).
        # ipt_entry next_offset/counters at 90/96, ip6t_entry at 142/152.
        changed=[False];counter=[0];calls=[]
        def getsockopt(fd,level,option,attribute,length):
            size=ctypes.cast(length,ctypes.POINTER(ctypes.c_uint))[0]
            address=ctypes.cast(attribute,ctypes.c_void_p).value
            raw=bytearray(ctypes.string_at(address,size))
            self.assertEqual(raw[:32],b'filter'.ljust(32,b'\0'))
            calls.append((level.value,option.value))
            header,next_at,counters_at=(112,90,96) if level.value==0 else (168,142,152)
            entry_size=header+40
            if option.value==64:
                self.assertEqual(size,84)
                struct.pack_into('=II',raw,76,1,entry_size)
            else:
                self.assertEqual(option.value,65)
                self.assertEqual(size,40+entry_size)
                self.assertEqual(struct.unpack_from('=I',raw,32)[0],entry_size)
                struct.pack_into('=H',raw,40+next_at,entry_size)
                counter[0]+=1
                struct.pack_into('=QQ',raw,40+counters_at,counter[0],counter[0]*100)
                raw[-1]=int(changed[0])
            ctypes.memmove(address,bytes(raw),size)
            return 0
        sock=mock.MagicMock();sock.__enter__.return_value.fileno.return_value=17
        with mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='aarch64')), \
             mock.patch.object(p.socket,'socket',return_value=sock), \
             mock.patch.object(p,'_LIBC',mock.Mock(getsockopt=getsockopt),create=True), \
             mock.patch.object(p.subprocess,'run',side_effect=AssertionError('no fork')):
            files=(b'0',b'0',b'filter\n',b'filter\n',None)
            first=p._legacy_inventory(files)
            self.assertEqual(first,p._legacy_inventory(files),'traffic counters are not policy changes')
            changed[0]=True
            self.assertNotEqual(first,p._legacy_inventory(files),'same size replacement must alarm')
            self.assertEqual(set(calls),{(0,64),(0,65),(41,64),(41,65)})

    def test_legacy_query_denied_truncated_or_unbounded_is_not_empty(self):
        sock=mock.MagicMock();sock.__enter__.return_value.fileno.return_value=17
        for mode in ('denied','truncated','bound','bad_offset'):
            def query(fd,level,option,attribute,length):
                if mode=='denied':
                    ctypes.set_errno(errno.EPERM);return -1
                if mode=='truncated':
                    ctypes.cast(length,ctypes.POINTER(ctypes.c_uint))[0]=1
                address=ctypes.cast(attribute,ctypes.c_void_p).value
                if option.value==64:
                    ctypes.memmove(address+76,struct.pack('=II',1,(4<<20)+1 if mode=='bound' else 112),8)
                return 0
            with self.subTest(mode=mode), \
                 mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
                 mock.patch.object(p.socket,'socket',return_value=sock), \
                 mock.patch.object(p,'_LIBC',mock.Mock(getsockopt=query),create=True):
                with self.assertRaises((OSError,ValueError)):
                    p._legacy_inventory((b'0',b'0',b'filter\n',None,None))

    def test_legacy_hash_budget_is_shared_across_tables_and_families(self):
        for count,size in ((3000,600000),(5000,1000000)):
            calls=[]
            def query(_sock,level,option,raw):
                calls.append((level,option))
                if option==64:return raw[:76]+struct.pack('=II',count,size)
                data=bytearray(raw)
                step=size//count
                next_at=90 if level==socket.IPPROTO_IP else 142
                for offset in range(40,len(data),step):struct.pack_into('=H',data,offset+next_at,step)
                return bytes(data)
            with self.subTest(count=count), \
                 mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
                 mock.patch.object(p.socket,'socket',return_value=mock.MagicMock()), \
                 mock.patch.object(p,'_legacy_getsockopt',side_effect=query):
                with self.assertRaisesRegex(ValueError,'legacy hash budget'):
                    p._legacy_inventory((b'0',b'0',b'filter\n',b'filter\n',None))
                self.assertEqual(sum(option==65 for _,option in calls),1)

    def test_legacy_entry_budget_checked_before_get_entries_below_byte_budget(self):
        def query(_sock,_level,option,raw):
            self.assertEqual(option,64,'over-budget entries must never be fetched')
            return raw[:76]+struct.pack('=II',8193,8193*112)
        with mock.patch.object(p.os,'uname',return_value=mock.Mock(machine='x86_64')), \
             mock.patch.object(p.socket,'socket',return_value=mock.MagicMock()), \
             mock.patch.object(p,'_legacy_getsockopt',side_effect=query):
            with self.assertRaisesRegex(ValueError,'legacy hash budget'):
                p._legacy_inventory((b'0',b'0',b'filter\n',None,None))

    def test_membership_baseline_published_only_after_successful_assessment(self):
        admitted=(Path('/fixture/cgroup.procs'),frozenset((42,)))
        baseline={'cgroup':None}
        with mock.patch.object(p,'guard_lock',side_effect=lambda **_:contextlib.nullcontext()), \
             mock.patch.object(p,'link_identities',return_value=frozenset()), \
             mock.patch.object(p,'get_generation',return_value=7), \
             mock.patch.object(p,'state',return_value=(b'',{'armed':'1','uplink':'eth0'})), \
             mock.patch.object(p,'assessment_options',return_value={}), \
             mock.patch.object(p,'assess_foreign_policy',return_value={'foreign_projection_sha256':'a'*64}), \
             mock.patch.object(p,'cgroup_members',return_value=admitted) as members:
            p.stable_assessment(None,baseline)
            self.assertEqual(baseline['cgroup'],admitted)
            before=dict(baseline)
            members.side_effect=ValueError('foreign process')
            with self.assertRaises(ValueError):p.stable_assessment(None,baseline)
            self.assertEqual(baseline,before)

    def test_pinned_actor_loader_registers_dataclass_identity_and_refuses_new_generation(self):
        import hashlib,json,sys
        raw=b'from dataclasses import dataclass\ndef _own_source(): return {}\n@dataclass\nclass Fixture: value: int\n'
        def read(path,*_):
            if str(path).endswith('auto-guardian-install.json'):
                return json.dumps({'watchdog_sha256':hashlib.sha256(raw).hexdigest()}).encode()
            return raw
        name='aegis_foreign_monitor_watchdog'
        original=sys.modules.pop(name,None)
        try:
            with mock.patch.object(p,'_ACTOR_MODULE',None),mock.patch.object(p,'trusted_read',side_effect=read):
                loaded=p.actor_module();self.assertIs(sys.modules[name],loaded)
                self.assertEqual(loaded.Fixture(7).value,7)
                self.assertIs(p.actor_module(),loaded)
                raw+=b'# changed generation\n'
                with self.assertRaisesRegex(ValueError,'generation changed'):p.actor_module()
        finally:
            sys.modules.pop(name,None)
            if original is not None:sys.modules[name]=original

    @unittest.skipUnless(__import__('os').geteuid()==0,'root-owned kernel flock fixture')
    def test_borrowed_original_ofd_does_not_unlock_or_reacquire_active_lease(self):
        import os,tempfile,fcntl
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with mock.patch.object(p,'LOCK',path), \
                     mock.patch.object(p,'borrow_actor_guard',side_effect=lambda:(os.dup(held),None)) as borrow:
                    with p.guard_lock() as received:
                        self.assertEqual(os.fstat(received).st_ino,os.fstat(held).st_ino)
                        fcntl.flock(received,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    borrow.assert_called_once()
                other=os.open(path,os.O_RDONLY)
                try:
                    with self.assertRaises(BlockingIOError):fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
                finally:os.close(other)
            finally:os.close(held)
            other=os.open(path,os.O_RDONLY)
            try:fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(other)

    @unittest.skipUnless(__import__('os').geteuid()==0,'root-owned kernel flock fixture')
    def test_finished_writer_is_exclusive_before_snapshot_without_borrow(self):
        import os,tempfile,fcntl
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                def finished():
                    fcntl.flock(held,fcntl.LOCK_UN)
                    raise p.LeaseUnavailable()
                with mock.patch.object(p,'LOCK',path),mock.patch.object(p,'borrow_actor_guard',side_effect=finished):
                    with p.guard_lock() as received:
                        self.assertIsNone(p._BORROW_CONTEXT)
                        self.assertEqual(os.fstat(received).st_ino,os.fstat(held).st_ino)
                        with self.assertRaises(BlockingIOError):fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(held)

    @unittest.skipUnless(__import__('os').geteuid()==0,'root-owned kernel flock fixture')
    def test_live_unknown_writer_and_replaced_inode_still_refuse(self):
        import os,tempfile,fcntl
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
            try:
                fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with mock.patch.object(p,'LOCK',path), \
                     mock.patch.object(p,'borrow_actor_guard',side_effect=p.LeaseUnavailable), \
                     mock.patch.object(p,'_wait_authenticated_transition',side_effect=p.LeaseUnavailable), \
                     mock.patch.object(p,'publish_drift') as sticky, \
                     mock.patch.object(p,'stop_owned_units',return_value=True) as stops:
                    with self.assertRaises(p.LeaseUnavailable):
                        with p.guard_lock():self.fail('live unknown holder admitted')
                    sticky.assert_called_once_with(True)
                    stops.assert_called_once()
                def replaced():
                    fcntl.flock(held,fcntl.LOCK_UN);path.rename(path.with_name('retained-original'))
                    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
                    raise p.LeaseUnavailable()
                with mock.patch.object(p,'LOCK',path),mock.patch.object(p,'borrow_actor_guard',side_effect=replaced):
                    with self.assertRaisesRegex(ValueError,'lock changed'):
                        with p.guard_lock():self.fail('replacement admitted')
            finally:os.close(held)

    @unittest.skipUnless(hasattr(__import__('os'), 'pidfd_open'), 'Linux PIDFD')
    def test_dead_pid1_candidate_does_not_create_authority_or_hide_live_writer(self):
        import os, subprocess, tempfile, fcntl
        child=subprocess.Popen(['/bin/true']);pid=child.pid;child.wait(timeout=5)
        facts={'MainPID':str(pid),'ControlPID':str(pid)}
        with mock.patch.object(p,'_borrow_rotation_guard',return_value=None), \
             mock.patch.object(p,'actor_module'), \
             mock.patch.object(p,'state',return_value=(b'',{'manager':'systemd-networkd.service'})), \
             mock.patch.object(p,'_actor_facts',return_value=facts):
            # Real ESRCH, rather than a manufactured validation exception.
            with self.assertRaises(p.LeaseUnavailable):p.borrow_actor_guard()
            with tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
                try:
                    fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    if os.geteuid()==0:
                        with mock.patch.object(p,'LOCK',path), \
                             mock.patch.object(p,'_wait_authenticated_transition',side_effect=p.LeaseUnavailable), \
                             mock.patch.object(p,'publish_drift'), \
                             mock.patch.object(p,'stop_owned_units',return_value=True), \
                             self.assertRaises(p.LeaseUnavailable):
                            with p.guard_lock():self.fail('unknown live writer admitted')
                finally:os.close(held)
            with mock.patch.object(p.os,'pidfd_open',side_effect=PermissionError('PRIVATE_SENTINEL')):
                with self.assertRaises(PermissionError):p.borrow_actor_guard()

    @unittest.skipUnless(hasattr(__import__('os'),'pidfd_open') and __import__('os').geteuid()==0,'Linux root PIDFD/flock')
    def test_actor_exit_after_pidfd_open_or_during_proc_read_requires_exclusive_original_inode(self):
        import os,subprocess,tempfile,fcntl,select,re
        from types import SimpleNamespace
        def alive(fd):
            poll=select.poll();poll.register(fd,select.POLLIN);return not poll.poll(0)
        actor=SimpleNamespace(Refused=RuntimeError,_alive=alive,
            _pidfd_pid=lambda fd:int(re.search(r'^Pid:\s*([0-9]+)',Path('/proc/self/fdinfo/'+str(fd)).read_text(),re.M)[1]))
        for when in ('after_open','during_proc'):
            with tempfile.TemporaryDirectory()as folder:
                path=Path(folder)/'guard.lock';held=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
                child=subprocess.Popen([sys.executable,'-c',
                    'import fcntl,time;fcntl.flock('+str(held)+',fcntl.LOCK_EX);print("ready",flush=True);time.sleep(20)'],
                    pass_fds=(held,),stdout=subprocess.PIPE)
                try:
                    self.assertTrue(select.select([child.stdout],[],[],3)[0]);self.assertEqual(child.stdout.readline(),b'ready\n')
                    os.close(held);held=None;real_open=os.pidfd_open;real_read=Path.read_text
                    def exited():
                        if child.poll()is None:child.terminate();child.wait(timeout=3)
                    def opened(pid,*args):
                        fd=real_open(pid,*args)
                        if when=='after_open':exited()
                        return fd
                    def read(leaf,*args,**kwargs):
                        if str(leaf)=='/proc/'+str(child.pid)+'/cgroup'and when=='during_proc':
                            exited();raise FileNotFoundError()
                        return real_read(leaf,*args,**kwargs)
                    library=SimpleNamespace(pidfd_getfd=mock.Mock(side_effect=AssertionError('dead actor cannot lend FD')))
                    facts={'MainPID':str(child.pid),'ControlPID':str(child.pid)}
                    with mock.patch.object(p,'LOCK',path),mock.patch.object(p,'_borrow_rotation_guard',return_value=None), \
                         mock.patch.object(p,'actor_module',return_value=actor), \
                         mock.patch.object(p,'state',return_value=(b'',{'manager':'systemd-networkd.service'})), \
                         mock.patch.object(p,'_actor_facts',return_value=facts),mock.patch.object(p,'_LIBC',library), \
                         mock.patch.object(p.os,'pidfd_open',side_effect=opened),mock.patch.object(Path,'read_text',read):
                        with p.guard_lock()as received:
                            self.assertIsNone(p._BORROW_CONTEXT)
                            self.assertEqual(os.fstat(received).st_ino,path.stat().st_ino)
                            other=os.open(path,os.O_RDONLY)
                            try:
                                with self.assertRaises(BlockingIOError):fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
                            finally:os.close(other)
                    library.pidfd_getfd.assert_not_called()
                finally:
                    if held is not None:os.close(held)
                    if child.poll()is None:child.terminate();child.wait(timeout=3)
                    child.stdout.close()

    @unittest.skipUnless(hasattr(__import__('os'),'pidfd_open'),'Linux PIDFD')
    def test_live_foreign_actor_identity_never_becomes_completed_actor_fallback(self):
        import os,subprocess,select,re
        from types import SimpleNamespace
        child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)'])
        def alive(fd):
            poll=select.poll();poll.register(fd,select.POLLIN);return not poll.poll(0)
        actor=SimpleNamespace(Refused=RuntimeError,_alive=alive,
            _pidfd_pid=lambda fd:int(re.search(r'^Pid:\s*([0-9]+)',Path('/proc/self/fdinfo/'+str(fd)).read_text(),re.M)[1]))
        library=SimpleNamespace(pidfd_getfd=mock.Mock(side_effect=AssertionError('foreign actor cannot lend FD')))
        try:
            with mock.patch.object(p,'_borrow_rotation_guard',return_value=None),mock.patch.object(p,'actor_module',return_value=actor), \
                 mock.patch.object(p,'state',return_value=(b'',{'manager':'systemd-networkd.service'})), \
                 mock.patch.object(p,'_actor_facts',return_value={'MainPID':str(child.pid),'ControlPID':str(child.pid)}), \
                 mock.patch.object(p,'_LIBC',library):
                # The live child is in the test worker cgroup, not the claimed
                # source-pinned guardian unit. No actor exit can hide that.
                with self.assertRaisesRegex(p.ActorIdentityRefused,'OFD actor identity changed')as caught:p.borrow_actor_guard()
                self.assertEqual(p.refusal_coordinates(caught.exception)['identity_failure'],'cgroup')
                read=Path.read_text;stat=p.os.stat
                def known_cgroup(leaf,*args,**kw):
                    if str(leaf)=='/proc/'+str(child.pid)+'/cgroup':return '0::/system.slice/aegis-auto-guardian-watchdog.service\n'
                    return read(leaf,*args,**kw)
                def foreign_netns(leaf,*args,**kw):
                    if str(leaf)=='/proc/'+str(child.pid)+'/ns/net':return SimpleNamespace(st_ino=-1)
                    return stat(leaf,*args,**kw)
                with mock.patch.object(Path,'read_text',known_cgroup),mock.patch.object(p.os,'stat',foreign_netns):
                    with self.assertRaises(p.ActorIdentityRefused)as caught:p.borrow_actor_guard()
                row=p.refusal_coordinates(caught.exception)
                self.assertEqual((row['actor_kind'],row['identity_failure']),('watchdog','netns'))
            library.pidfd_getfd.assert_not_called();self.assertIsNone(child.poll())
        finally:child.terminate();child.wait(timeout=3)

    def test_sticky_drift_preserves_first_incident_on_restart(self):
        import json,tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'drift.json'
            with mock.patch.object(p,'DRIFT',path),mock.patch.object(Path,'read_text',return_value='fixture-boot'):
                p.publish_drift(True)
                before=path.read_bytes()
                with mock.patch.object(p,'trusted_read',side_effect=lambda x,*_,**kw:x.read_bytes()) as read:
                    p.publish_drift(True)
                    read.assert_called_once_with(path,4096,sync=True)
                self.assertEqual(path.read_bytes(),before)
                self.assertEqual(json.loads(before)['reason'],'foreign_policy_drift')

    def test_missing_ufw_is_diagnostic_and_remains_a_refusal(self):
        with mock.patch.object(p,'run',return_value=b'{"nftables":[]}'):
            self.assertEqual(p.ufw_table_status(),'missing')
        with mock.patch.object(p,'run',side_effect=OSError('unavailable')):
            self.assertEqual(p.ufw_table_status(),'unknown')

    def test_disarmed_stop_does_not_reblock_or_wait_on_purge_lock(self):
        with mock.patch.object(p,'state',return_value=(b'',{'armed':'0'})),\
             mock.patch.object(p,'guard_lock',side_effect=AssertionError('purge deadlock')):
            p.revoke()

    def test_full_disk_cannot_prevent_block_and_client_stop(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv);return mock.Mock(returncode=0,stdout=b'')
        with mock.patch.object(p,'state',return_value=(b'',{'armed':'1'})), \
             mock.patch.object(p,'guard_lock',side_effect=lambda:contextlib.nullcontext(9)), \
             mock.patch.object(p,'publish_drift',side_effect=OSError(errno.ENOSPC,'full')), \
             mock.patch.object(p.subprocess,'run',side_effect=run):
            with self.assertRaises(ValueError):p.revoke()
        self.assertEqual(calls[0],['/bin/bash',p.HELPER,'block'])
        self.assertTrue(any(x[:3]==['systemctl','--no-block','stop'] for x in calls))

    def test_failed_block_still_requests_stopping_client(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            if argv[0]=='/bin/bash':raise p.subprocess.TimeoutExpired(argv,40)
            return mock.Mock(returncode=0,stdout=b'')
        with mock.patch.object(p,'state',return_value=(b'',{'armed':'1'})), \
             mock.patch.object(p,'guard_lock',side_effect=lambda:contextlib.nullcontext(9)), \
             mock.patch.object(p,'publish_drift'), \
             mock.patch.object(p.subprocess,'run',side_effect=run):
            with self.assertRaises(ValueError):p.revoke()
        self.assertTrue(any(x==['systemctl','--no-block','stop','aegis-client.service'] for x in calls))

    def test_absent_auto_glob_is_not_a_failed_client_stop(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            return mock.Mock(returncode=0,stdout=b'')
        with mock.patch.object(p.subprocess,'run',side_effect=run):
            self.assertTrue(p.stop_owned_units({'aegis-client.service',
                'aegis-auto@*.service','aegis-auto-config.service'}))
        self.assertEqual([argv for argv in calls if argv[:3] ==
                          ['systemctl','--no-block','stop']],
                         [['systemctl','--no-block','stop','aegis-client.service']])

    def test_failed_private_unit_bullet_still_gets_stopped(self):
        private='aegis-auto@' + 'a'*64 + '.service'
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            output=('● '+private+' loaded failed failed fixture\n').encode() \
                if argv[1]=='list-units' else b''
            return mock.Mock(returncode=0,stdout=output)
        with mock.patch.object(p.subprocess,'run',side_effect=run):
            self.assertTrue(p.stop_owned_units({'aegis-client.service',
                'aegis-auto@*.service','aegis-auto-config.service'}))
        self.assertIn(['systemctl','--no-block','stop',private],calls)

    def test_unavailable_unit_inventory_attempts_prior_fixed_stops(self):
        calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            return mock.Mock(returncode=1 if argv[1]=='list-units' else 0,
                             stdout=b'')
        with mock.patch.object(p.subprocess,'run',side_effect=run):
            self.assertFalse(p.stop_owned_units({'aegis-client.service',
                'aegis-auto@*.service','aegis-auto-config.service'}))
        for unit in ('aegis-client.service','aegis-auto@*.service',
                     'aegis-auto-config.service'):
            self.assertIn(['systemctl','--no-block','stop',unit],calls)

    def test_guard_lock_retains_context_manager_protocol(self):
        with mock.patch.object(p, 'LOCK', Path('/nonexistent-guard-lock')):
            context = p.guard_lock(reserve_assessment=True)
            self.assertTrue(hasattr(context, '__enter__'))
            self.assertTrue(hasattr(context, '__exit__'))


class ManagerLeasePinTransitionTests(unittest.TestCase):
    """r23d: networkd's manager-ready hook lends FD9 and publishes the lease
    pin as receipt then nft. A borrowed read between them saw a pinned receipt
    and the acquisition-only kernel rules of the same incarnation."""

    FIELDS = {'manager': 'systemd-networkd.service'}
    PINNED = {'schema': 'aegis_device_guard_binding_v2', 'boot_id': 'b' * 8,
              'state_sha256': 'c' * 64, 'path': 'system.slice/systemd-networkd.service',
              'inode': '19268', 'invocation': 'd' * 32, 'ifindex': 2,
              'dhcp4_server': '10.0.2.2', 'dhcp6_server': None}

    def test_manager_hook_lender_adds_only_the_acquisition_view_of_the_same_incarnation(self):
        context = {'transient': True, 'actor_unit': 'systemd-networkd.service'}
        managers = p.manager_candidates(dict(self.PINNED), context, self.FIELDS)
        self.assertEqual(managers, [None, self.PINNED,
                                    dict(self.PINNED, dhcp4_server=None, dhcp6_server=None)])
        for key in ('boot_id', 'state_sha256', 'path', 'inode', 'invocation', 'ifindex'):
            self.assertEqual(managers[2][key], self.PINNED[key])

    def test_other_lenders_or_unpinned_receipts_add_nothing(self):
        unpinned = dict(self.PINNED, dhcp4_server=None)
        for context, manager in (
                ({'transient': True, 'actor_unit': 'systemd-networkd.service'}, unpinned),
                ({'transient': True, 'actor_unit': 'aegis-auto-guardian-watchdog.service',
                  'reboot_deny': True}, dict(self.PINNED)),
                ({'private_unit': None, 'actor_unit': 'aegis-auto-guardian.service'}, dict(self.PINNED)),
                ({'transient': True, 'actor_unit': 'NetworkManager.service'}, dict(self.PINNED)),
                ({'transient': True, 'actor_unit': 'systemd-networkd.service'},
                 dict(self.PINNED, schema='aegis_device_guard_binding_v1'))):
            with self.subTest(context=context, manager=manager):
                self.assertEqual(p.manager_candidates(manager, context, self.FIELDS), [None, manager])
        self.assertEqual(p.manager_candidates(None, {'transient': True,
                         'actor_unit': 'systemd-networkd.service'}, self.FIELDS), [None, None])

    def test_candidate_pairs_are_unique_and_within_the_policy_bound(self):
        context = {'transient': True, 'actor_unit': 'systemd-networkd.service'}
        pairs = p.candidate_pairs(None, p.manager_candidates(dict(self.PINNED), context, self.FIELDS))
        self.assertEqual(len(pairs), 3)
        self.assertEqual(len({repr(pair) for pair in pairs}), 3)
        self.assertEqual(len(p.candidate_pairs(None, [None, None])), 1)

    def options(self, lender, manager_unit, receipt):
        import json
        context = {'private_unit': None, 'transient': True, 'actor_unit': lender}
        fields = {'manager': manager_unit, 'uplink': 'enp0s1'}
        facts = ('MainPID=0\nControlPID=4242\nActiveState=activating\nInvocationID=' +
                 receipt['invocation'] + '\nControlGroup=/system.slice/' + manager_unit + '\nSubState=start-post\n')
        real_stat = Path.stat
        def stat(path, *args, **kwargs):
            if str(path) == '/sys/fs/cgroup/system.slice/' + manager_unit:
                return os.stat_result((0o40755, int(receipt['inode']), 0, 2, 0, 0, 0, 0, 0, 0))
            return real_stat(path, *args, **kwargs)
        def read_text(path, *args, **kwargs):
            if str(path) == '/proc/sys/kernel/random/boot_id':return receipt['boot_id'] + '\n'
            if str(path) == '/sys/class/net/enp0s1/ifindex':return str(receipt['ifindex']) + '\n'
            raise AssertionError(str(path))
        with mock.patch.object(p, '_BORROW_CONTEXT', context), \
             mock.patch.object(p, 'state', return_value=(b'guard-state', fields)), \
             mock.patch.object(p, 'run', return_value=facts.encode()), \
             mock.patch.object(p, 'trusted_read', return_value=json.dumps(receipt).encode()), \
             mock.patch.object(Path, 'exists', return_value=True), \
             mock.patch.object(Path, 'stat', stat), \
             mock.patch.object(Path, 'read_text', read_text), \
             mock.patch.object(p.hashlib, 'sha256', return_value=mock.Mock(hexdigest=lambda: receipt['state_sha256'])):
            options = p.assessment_options(fields)
            return options['binding_candidate_provider']()

    def receipt(self, unit):
        return dict(self.PINNED, boot_id='11111111-2222-3333-4444-555555555555',
                    path='system.slice/' + unit)

    def test_networkd_ready_hook_lender_yields_the_acquisition_view_through_assessment_options(self):
        receipt = self.receipt('systemd-networkd.service')
        pairs = self.options('systemd-networkd.service', 'systemd-networkd.service', receipt)
        self.assertEqual(pairs, [{'client': None, 'manager': None},
                                 {'client': None, 'manager': receipt},
                                 {'client': None, 'manager': dict(receipt, dhcp4_server=None,
                                                                  dhcp6_server=None)}])

    def test_networkmanager_hook_lender_yields_the_acquisition_view_for_its_own_receipt(self):
        receipt = self.receipt('NetworkManager.service')
        pairs = self.options('NetworkManager.service', 'NetworkManager.service', receipt)
        self.assertIn({'client': None, 'manager': dict(receipt, dhcp4_server=None, dhcp6_server=None)}, pairs)
        self.assertEqual(len(pairs), 3)


GUARD = Path(__file__).resolve().parents[1] / 'aegis-device-egress-guard.sh'


def load_guard_refresh():
    """The guard's refresh-client-dropin Python, without running its main()."""
    text = GUARD.read_text()
    start = text.index("<<'PY_DROPIN_REFRESH'\n") + len("<<'PY_DROPIN_REFRESH'\n")
    namespace = {'__name__': 'guard_refresh'}
    exec(text[start:text.index('\nPY_DROPIN_REFRESH\n', start)], namespace)
    return namespace


class MonitorRestartNonce(unittest.TestCase):
    """10 Nov review: the client restart handoff window exempts exactly one
    monitor stop, the guard's own restart. Any other stop still revokes."""

    BOOT = '11111111-2222-3333-4444-555555555555'
    NOW = 7_000_000_000_000
    SECOND = 1_000_000_000

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.nonce = self.dir / 'foreign-monitor-restart-nonce.json'
        self.boot = self.dir / 'boot_id'
        self.boot.write_text(self.BOOT + '\n')
        self.revokes = []
        self.handoff = {'unit': 'aegis-client.service'}
        # create=True keeps a missing seam an assertion, not an import error.
        for target, name, kwargs in (
                (p, 'MONITOR_RESTART_NONCE', {'new': self.nonce, 'create': True}),
                (p, 'BOOT_ID_PATH', {'new': self.boot, 'create': True}),
                (p, 'trusted_read', {'side_effect': lambda path, limit=4096: Path(path).read_bytes()}),
                (p.time, 'monotonic_ns', {'return_value': self.NOW}),
                (p, 'rotation_stop_authorized', {'return_value': False}),
                (p, '_ordinary_without_auto_lease', {'return_value': False}),
                (p._foreign_policy, '_restart_handoff_row', {'side_effect': lambda: self.handoff}),
                (p, 'revoke', {'side_effect': lambda **k: self.revokes.append(k)})):
            patcher = mock.patch.object(target, name, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def arm(self, **change):
        row = {'schema': 'aegis_foreign_monitor_restart_nonce_v1', 'boot_id': self.BOOT,
               'unit': 'aegis-foreign-policy-monitor.service', 'token': 'a' * 64,
               'created_monotonic_ns': self.NOW - self.SECOND,
               'deadline_monotonic_ns': self.NOW + 29 * self.SECOND}
        row.update(change)
        for key in [key for key, value in row.items() if value is KeyError]:
            del row[key]
        self.nonce.write_text(json.dumps(row, sort_keys=True) + '\n')
        os.chmod(self.nonce, 0o600)

    def leftovers(self):
        return sorted(path.name for path in self.dir.iterdir() if path != self.boot)

    def test_handoff_without_the_guard_nonce_revokes(self):
        # A root `systemctl stop` inside the 90 s client handoff window.
        p.monitor_stop()
        self.assertEqual(self.revokes, [{'leak_possible': True}])

    def test_one_nonce_admits_exactly_one_stop(self):
        self.arm()
        p.monitor_stop()
        self.assertEqual(self.revokes, [])
        self.assertEqual(self.leftovers(), [])
        # A second stop in the same handoff window finds no nonce.
        p.monitor_stop()
        self.assertEqual(self.revokes, [{'leak_possible': True}])

    def test_stale_foreign_or_malformed_nonce_revokes_and_is_consumed(self):
        cases = {
            'expired': {'deadline_monotonic_ns': self.NOW - 1},
            'not_yet_created': {'created_monotonic_ns': self.NOW + 1},
            'other_boot': {'boot_id': '99999999-2222-3333-4444-555555555555'},
            'unbounded': {'created_monotonic_ns': self.NOW - self.SECOND,
                          'deadline_monotonic_ns': self.NOW + 30 * self.SECOND},
            'other_unit': {'unit': 'aegis-client.service'},
            'other_schema': {'schema': 'aegis_client_restart_handoff_v1'},
            'short_token': {'token': 'a' * 63},
            'upper_token': {'token': 'A' * 64},
            'bool_deadline': {'deadline_monotonic_ns': True},
            'missing_token': {'token': KeyError},
            'extra_key': {'previous_pid': 200},
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.revokes.clear()
                self.arm(**change)
                p.monitor_stop()
                self.assertEqual(self.revokes, [{'leak_possible': True}])
                self.assertEqual(self.leftovers(), [])
        with self.subTest('not_json'):
            self.revokes.clear()
            self.nonce.write_bytes(b'{"schema":')
            p.monitor_stop()
            self.assertEqual(self.revokes, [{'leak_possible': True}])
            self.assertEqual(self.leftovers(), [])

    def test_nonce_without_a_live_handoff_revokes_and_is_still_spent(self):
        self.handoff = None
        self.arm()
        p.monitor_stop()
        self.assertEqual(self.revokes, [{'leak_possible': True}])
        self.assertEqual(self.leftovers(), [])

    def test_guard_writer_and_monitor_reader_agree_once(self):
        guard = load_guard_refresh()
        guard['MONITOR_NONCE'] = str(self.nonce)
        guard['BOOT_ID'] = str(self.boot)
        guard['publish_monitor_restart_nonce']()
        self.assertEqual(oct(self.nonce.stat().st_mode & 0o777), '0o600')
        row = json.loads(self.nonce.read_text())
        self.assertEqual(row['deadline_monotonic_ns'] - row['created_monotonic_ns'],
                         p.MONITOR_RESTART_NONCE_WINDOW_NS)
        self.assertEqual(self.leftovers(), [self.nonce.name])
        p.monitor_stop()
        p.monitor_stop()
        self.assertEqual(self.revokes, [{'leak_possible': True}])
        self.assertEqual(self.leftovers(), [])


if __name__=='__main__':unittest.main()
