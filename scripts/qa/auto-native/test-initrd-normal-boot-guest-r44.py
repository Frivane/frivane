#!/usr/bin/env python3
"""No boot claims: identity mutants and real private source-staging controls."""
import copy
import pwd
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

# Inert operator-site parameters for these fixtures (public export D-09).
os.environ['AEGIS_QA_GUEST_USER'] = 'qa-guest'
os.environ['AEGIS_QA_OPERATOR_HOME'] = '/home/qa-operator'
QA_GUEST_USER = 'qa-guest'
QA_GUEST_HOME = '/home/qa-guest.guest'
QA_HOME = '/home/qa-operator'

path = Path(__file__).with_name('initrd-normal-boot-guest-r44.py')
spec = importlib.util.spec_from_file_location('third_boot_component', path)
worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)


class ThirdBootChain(unittest.TestCase):
    def test_refused_apply_retains_real_bounded_step_command_diagnostics(self):
        marker_path = path.with_name('cloud-init-marker-guest-r21.py')
        spec = importlib.util.spec_from_file_location('real_marker_step', marker_path)
        marker = importlib.util.module_from_spec(spec); spec.loader.exec_module(marker)
        before = {'boot_id': '22222222-2222-2222-2222-222222222222',
                  'journal_boot_ids': ['1' * 32, '2' * 32]}
        marker.identity = mock.Mock(return_value=before)
        args = dict(source_sha='a' * 40, marker_identity=before)
        calls = [types.SimpleNamespace(returncode=0, stdout=b'{"phase":"prepared"}\n', stderr=b''),
                 types.SimpleNamespace(returncode=1, stdout=b'', stderr=b'callback refused: exact canary\n')]
        output = io.StringIO()
        with mock.patch.object(worker.os, 'geteuid', return_value=0), \
             mock.patch.object(worker.os, 'uname', return_value=types.SimpleNamespace(machine='aarch64')), \
             mock.patch.object(worker, 'load_source', return_value=(Path('/bound-source'), object(), marker)), \
             mock.patch.object(worker, 'marker_facts', return_value={'verified': True}), \
             mock.patch.object(marker.subprocess, 'run', side_effect=calls), \
             contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exit:
            worker.main(['prepare', json.dumps(args)])
        self.assertEqual(exit.exception.code, 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result['status'], 'refused')
        self.assertFalse(result['native39_acceptance'])
        self.assertEqual([r['exit'] for r in result['commands']], [0, 1])
        self.assertEqual(result['commands'][0]['stdout'], '{"phase":"prepared"}\n')
        failed = result['commands'][1]
        self.assertEqual(failed['stderr'], 'callback refused: exact canary\n')
        self.assertEqual(failed['stderr_sha256'], hashlib.sha256(calls[1].stderr).hexdigest())
        self.assertEqual(failed['argv'], ['bash', '/bound-source/install.sh', 'initrd-policy',
                                        'apply', '--backend', 'classic', '--opt-in'])

    def test_classic_preparation_failure_prevents_the_boot_image_build(self):
        step=mock.Mock()
        for value in ({'phase':'preparing'}, {'phase':'restoring'}, [], None):
            step.reset_mock();step._execute.return_value=json.dumps(value)
            with self.subTest(value=value),self.assertRaises(ValueError):
                worker.build_boot_policy(step,Path('/bound-source'),'classic')
            self.assertEqual(step._execute.call_count,1)
        step._execute.side_effect=OSError('preparation refused')
        with self.assertRaises(OSError):worker.build_boot_policy(step,Path('/bound-source'),'classic')

    def test_classic_uses_explicit_guide_preparation_and_dracut_keeps_its_path(self):
        step=mock.Mock();step._execute.side_effect=[json.dumps({'phase':'prepared'}),json.dumps({'status':'reboot_required'})]
        result,prep=worker.build_boot_policy(step,Path('/bound-source'),'classic')
        self.assertEqual(prep,{'phase':'prepared'});self.assertEqual(result['status'],'reboot_required')
        self.assertEqual(step._execute.call_args_list[0].args[1],
            ['bash','/bound-source/install.sh','initrd-policy','prepare-classic','--opt-in'])
        step=mock.Mock();step._execute.return_value=json.dumps({'status':'reboot_required'})
        _,prep=worker.build_boot_policy(step,Path('/bound-source'),'dracut')
        self.assertIsNone(prep);self.assertEqual(step._execute.call_count,1)

    def test_backend_is_classic_on_arm64_and_amd64_noble_and_dracut_on_amd64_resolute(self):
        def release(version):
            step=mock.Mock()
            step.read.return_value=('NAME="Ubuntu"\nVERSION_ID="%s"\nID=ubuntu\n' % version).encode()
            return step
        for machine,version,backend in (('aarch64','24.04','classic'),('aarch64','26.04','classic'),
                                        ('x86_64','24.04','classic'),('x86_64','26.04','dracut')):
            with self.subTest(machine=machine,version=version), \
                    mock.patch.object(worker.os,'uname',return_value=types.SimpleNamespace(machine=machine)):
                step=release(version)
                self.assertEqual(worker.boot_backend(step),backend)
                if machine=='x86_64':step.read.assert_called_once_with('/etc/os-release')
                else:step.read.assert_not_called()
        for machine,raw in (('x86_64',b'VERSION_ID="22.04"\n'),('x86_64',b'NAME="Ubuntu"\n'),
                            ('x86_64',b'VERSION_ID="24.04"\nVERSION_ID="26.04"\n'),('riscv64',b'VERSION_ID="24.04"\n'),
                            ('arm64',b'VERSION_ID="24.04"\n')):
            step=mock.Mock();step.read.return_value=raw
            with self.subTest(machine=machine,raw=raw), \
                    mock.patch.object(worker.os,'uname',return_value=types.SimpleNamespace(machine=machine)), \
                    self.assertRaisesRegex(ValueError,'unsupported_boot_backend'):
                worker.boot_backend(step)

    def setUp(self):
        self.before = dict(boot_id='22222222-2222-2222-2222-222222222222',
            journal_boot_ids=['1'*32, '2'*32], machine_id='a'*32,
            root_filesystem={'source':'/dev/vda1','fstype':'ext4','uuid':'nonbooted-fixture'},
            host_public_keys={'fixture':'nonbooted-key'}, kernel='nonbooted-kernel', cloud_init_version='26.1')
        self.after = dict(self.before, boot_id='33333333-3333-3333-3333-333333333333',
            journal_boot_ids=['1'*32,'2'*32,'3'*32])

    def test_exact_one_more_boot_accepts_only_the_identity_component(self):
        self.assertIsNone(worker.check_boot_chain(self.before,self.after))

    def test_no_boot_extra_boot_and_reordered_history_refuse(self):
        for history in (['1'*32,'2'*32],['1'*32,'2'*32,'4'*32,'3'*32],['2'*32,'1'*32,'3'*32]):
            with self.subTest(history=history),self.assertRaises(ValueError):
                worker.check_boot_chain(self.before,dict(self.after,journal_boot_ids=history))
        with self.assertRaises(ValueError):worker.check_boot_chain(self.before,self.before)

    def test_all_identity_changes_and_malformed_boot_ids_refuse(self):
        for field in ('machine_id','root_filesystem','host_public_keys','kernel','cloud_init_version','boot_id'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                worker.check_boot_chain(self.before,dict(self.after,**{field:None}))
        with self.assertRaises(ValueError):worker.check_boot_chain(dict(self.before,boot_id=[]),self.after)

    def test_missing_extra_or_changed_source_roster_refuses(self):
        good=dict(source_sha='a'*40,checkout=(QA_GUEST_HOME + '/aegis'),
            files={name:'b'*64 for name in worker.FILES})
        worker.validate_arguments(good)
        for value in (dict(good,source_sha='HEAD'),dict(good,checkout='/tmp/arbitrary'),
            dict(good,files={}),dict(good,files={**good['files'],'/etc/shadow':'b'*64})):
            with self.subTest(value=value),self.assertRaises(ValueError):worker.validate_arguments(value)


@unittest.skipUnless(os.geteuid()==0,'real trusted source staging needs root')
class PrivateSourceStaging(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.source=self.root/'source';self.source.mkdir(mode=0o700)
        self.execution=self.root/'execution'
        self.files={}
        for name in worker.FILES:
            target=self.source/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=('nonexecuted source canary '+name).encode();target.write_bytes(raw)
            self.files[name]=hashlib.sha256(raw).hexdigest()
        self.args=dict(source_sha='a'*40,checkout=(QA_GUEST_HOME + '/aegis'),files=self.files)
        real_path=Path
        patch=mock.patch.object(worker,'Path',side_effect=lambda value:
            self.source if value==(QA_GUEST_HOME + '/aegis')else real_path(value))
        patch.start();self.addCleanup(patch.stop)
        patch=mock.patch.object(worker,'EXECUTION',self.execution);patch.start();self.addCleanup(patch.stop)

    def test_only_exact_source_files_are_copied_once_with_closed_modes(self):
        root=worker.source_stage(self.args)
        actual={str(p.relative_to(root))for p in root.rglob('*')if p.is_file()}
        self.assertEqual(actual,set(worker.FILES))
        for name in worker.FILES:
            self.assertEqual((root/name).read_bytes(),(self.source/name).read_bytes())
            self.assertEqual((root/name).stat().st_mode&0o777,0o500)
        with self.assertRaises(ValueError):worker.source_stage(self.args)

    def test_changed_last_member_refuses_before_any_staging_directory(self):
        (self.source/worker.FILES[-1]).write_bytes(b'changed')
        with self.assertRaises(ValueError):worker.source_stage(self.args)
        self.assertFalse(self.execution.exists())

    def test_execution_parent_alias_is_never_followed(self):
        outside=self.root/'outside';outside.mkdir(mode=0o700)
        self.execution.symlink_to(outside,target_is_directory=True)
        with self.assertRaises(ValueError):worker.source_stage(self.args)
        self.assertEqual(list(outside.iterdir()),[])


if __name__=='__main__':unittest.main()
