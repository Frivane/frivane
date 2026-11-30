#!/usr/bin/env python3
"""Inert third-boot custody mutations; no VM, network or boot admission."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

path=Path(__file__).with_name('initrd-normal-boot-profile-r44.py')
spec=importlib.util.spec_from_file_location('third_boot_profile',path)
driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)


class Custody(unittest.TestCase):
    def test_third_boot_imports_the_exact_r44_marker_profile(self):
        self.assertEqual(Path(driver.common.__file__).name, 'cloud-init-marker-profile-r44.py')

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.marker=dict(schema=driver.common.RECORD_SCHEMA,status='attested_disabled_by_marker',
            vm=driver.VM,binding_sha256='b'*64,source_sha='a'*40,
            before_boot_id='11111111-1111-1111-1111-111111111111',
            after_boot_id='22222222-2222-2222-2222-222222222222')
        before=dict(boot_id=self.marker['after_boot_id'],journal_boot_ids=['1'*32,'2'*32],
            machine_id='c'*32,root_filesystem={'uuid':'nonbooted-canary'},
            host_public_keys={'fixture':'nonbooted-canary'},kernel='nonbooted-kernel',cloud_init_version='26.1')
        after=dict(before,boot_id='33333333-3333-3333-3333-333333333333',journal_boot_ids=['1'*32,'2'*32,'3'*32])
        base=dict(schema=driver.SCHEMA,vm=driver.VM,source_sha='a'*40,binding_sha256='b'*64,
            release_acceptance=False,native39_acceptance=False,invariants={'disk_ino':123},worker_sha256='d'*64)
        guest=dict(schema=driver.GUEST_SCHEMA,source_sha='a'*40,step_sha256='d'*64,
            release_acceptance=False,installed_auto_acceptance=False,native39_acceptance=False,owner={'images':'nonbooted-canary'})
        self.prepared=dict(base,status='networkless_initrd_reboot_pending',guest=dict(guest,identity=before))
        self.attest=dict(base,status='networkless_boot_component_verified',guest=dict(guest,
            status='networkless_boot_component_verified',identity=after))
        self.ready=dict(vm=driver.VM,source_sha='a'*40,boot_id=after['boot_id'])
        self.persist()

    def write(self,path,value):
        raw=(json.dumps(value,sort_keys=True)+'\n').encode();path.write_bytes(raw);path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def persist(self):
        self.attest['marker_record_sha256']=self.write(self.root/'marker-profile-r21.attest.json',self.marker)
        self.attest['prepared_record_sha256']=self.write(driver.phase_record(self.root,'prepare'),self.prepared)
        self.write(driver.phase_record(self.root,'attest'),self.attest)
        self.write(driver.phase_record(self.root,'reboot'),{'nonexecuted':'reboot-canary'})
        driver_record=dict(schema='aegis_r44_third_boot_driver_v1',status='third_normal_boot_attested',
            vm=driver.VM,source_sha=self.marker['source_sha'],binding_sha256=self.marker['binding_sha256'],
            before_boot_id=self.marker['after_boot_id'],after_boot_id=self.attest['guest']['identity']['boot_id'],
            marker_record_sha256=self.attest['marker_record_sha256'],invariants=self.attest['invariants'],
            driver_sha256=driver.common.sha((path.parent/'run-initrd-normal-boot-r44.py').read_bytes()),
            release_acceptance=False,native39_acceptance=False,installed_auto_acceptance=False,
            phase_sha256={name:driver.common.sha(driver.phase_record(self.root,name).read_bytes())for name in('prepare','reboot','attest')})
        self.write(self.root/'initrd-normal-boot-r44.driver.json',driver_record)


    def refused(self):
        with self.assertRaises((driver.common.Refused,ValueError,KeyError)):
            driver.require_profile(self.root,self.marker,self.ready)

    def test_exact_three_boot_custody_is_only_component_identity(self):
        self.assertEqual(driver.require_profile(self.root,self.marker,self.ready),self.ready['boot_id'])

    def test_old_marker_boot_readiness_never_qualifies(self):
        self.ready['boot_id']=self.marker['after_boot_id'];self.refused()

    def test_missing_or_changed_preparation_receipt_refuses(self):
        driver.phase_record(self.root,'prepare').unlink();self.refused()

    def test_closed_vm_source_worker_or_disk_replacement_refuses(self):
        for field,value in (('vm','aegis-b02-native39-20261029-r36'),('source_sha','f'*40),
                            ('worker_sha256','e'*64),('invariants',{'disk_ino':124})):
            old=copy.deepcopy(self.attest);self.attest[field]=value;self.persist();self.refused();self.attest=old

    def test_extra_boot_or_root_change_cannot_borrow_the_same_current_boot(self):
        for field,value in (('journal_boot_ids',['1'*32,'2'*32,'4'*32,'3'*32]),
                            ('root_filesystem',{'uuid':'different'})):
            old=copy.deepcopy(self.attest);self.attest['guest']['identity'][field]=value
            self.persist();self.refused();self.attest=old

    def test_changed_image_generation_and_release_claim_refuse(self):
        self.attest['guest']['owner']={'images':'changed'};self.persist();self.refused()
        self.setUp()
        self.attest['guest']['release_acceptance']=True;self.persist();self.refused()

    def test_missing_or_changed_driver_or_reboot_record_refuses(self):
        proof=self.root/'initrd-normal-boot-r44.driver.json';proof.unlink();self.refused()
        self.persist();driver.phase_record(self.root,'reboot').write_text('{}');self.refused()

    def test_truncated_or_wrong_guest_receipt_refuses(self):
        raw=(json.dumps(self.attest['guest'])+'\n').encode()
        for value in (raw.rstrip(b'\n'),b'{}\n'):
            with self.assertRaises(driver.common.Refused):driver.guest_receipt(value,'attest','d'*64)


if __name__=='__main__':unittest.main()
