#!/usr/bin/env python3
"""Source-bound third-boot SSH component, after the exact marker attestation.

Never creates, starts or restarts a VM. The separately reviewed native driver
must keep the original signed Stop and disk floor, and arrange a normal in-place
reboot between these phases. Native admission remains a separate gate.
"""
import argparse
import ast
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('marker_profile_component',HERE/'cloud-init-marker-profile-r21.py')
common=importlib.util.module_from_spec(spec);spec.loader.exec_module(common)
SCHEMA='aegis_r40_initrd_normal_boot_host_v1'
GUEST_SCHEMA='aegis_r40_initrd_normal_boot_guest_v1'
VM='aegis-b02-native39-20261030-r40'
WORKER='scripts/qa/auto-native/initrd-normal-boot-guest-r40.py'
PREFIX='initrd-normal-boot-r40.'


def phase_record(root,phase):return Path(root)/(PREFIX+phase+'.json')


def required_private(path):
    try:return common.private_file(path)
    except OSError as error:raise common.Refused('required_boot_custody_missing_or_untrusted') from error


def guest_receipt(raw,phase,worker_sha):
    lines=raw.split(b'\n')
    common.need(len(lines)>=2 and lines[0],'complete_boot_receipt_required')
    receipt=json.loads(lines[0])
    common.need(type(receipt)is dict and receipt.get('schema')==GUEST_SCHEMA and
        receipt.get('phase')==phase and receipt.get('step_sha256')==worker_sha and
        all(receipt.get(key)is False for key in
            ('release_acceptance','installed_auto_acceptance','native39_acceptance')),
        'boot_receipt_identity_refused')
    return receipt


def bound_source(binding):
    common.bound_source(binding)  # Exact clean Git and original marker recipe.
    repo=Path(binding['source_root']);sha=binding['source_sha']
    def read(name):
        raw=common.subprocess.check_output(['git','-C',str(repo),'show',sha+':'+name],timeout=15)
        common.need(raw==(repo/name).read_bytes(),'boot_source_differs_from_commit:'+name)
        return raw
    worker=read(WORKER)
    read('scripts/qa/auto-native/'+Path(__file__).name)
    tree=ast.parse(worker)
    files=next(ast.literal_eval(node.value)for node in tree.body if isinstance(node,ast.Assign)
        and any(isinstance(target,ast.Name)and target.id=='FILES'for target in node.targets))
    return worker,{name:common.sha(read(name))for name in files}


def marker_identity(binding):
    host=common.load_record(binding,'attest','attested_disabled_by_marker')
    phase_a=common.load_record(binding,'phase-a','marker_created_reboot_pending')
    raw=common.private_file(Path(binding['run_root'])/'marker-profile-r21.attest.stdout')
    step,_=common.bound_source(binding)
    receipt=common.parse_receipt(raw,'attest',common.sha(step))
    common.need(common.sha(raw.split(b'\n')[0])==host['receipt_sha256'],'marker_guest_receipt_changed')
    common.check_attestation(phase_a,receipt)
    return receipt['identity'],phase_a


def verify_phase_chain(root,marker,ready):
    """The original marker proof and a new exact third-boot proof are both needed."""
    root=Path(root);raw=required_private(phase_record(root,'attest'));record=json.loads(raw)
    prepared_raw=required_private(phase_record(root,'prepare'));prepared=json.loads(prepared_raw)
    marker_raw=required_private(root/'marker-profile-r21.attest.json')
    guest=record.get('guest',{})
    common.need(marker.get('schema')==common.RECORD_SCHEMA and marker.get('vm')==VM and
        marker.get('status')=='attested_disabled_by_marker' and
        record.get('schema')==SCHEMA and record.get('vm')==VM and
        record.get('status')=='networkless_boot_component_verified' and
        record.get('release_acceptance')is False and record.get('native39_acceptance')is False and
        prepared.get('schema')==SCHEMA and prepared.get('vm')==VM and
        prepared.get('status')=='networkless_initrd_reboot_pending' and
        record.get('prepared_record_sha256')==common.sha(prepared_raw) and
        record.get('marker_record_sha256')==common.sha(marker_raw) and
        record.get('binding_sha256')==prepared.get('binding_sha256')==marker.get('binding_sha256') and
        record.get('source_sha')==prepared.get('source_sha')==marker.get('source_sha')==ready.get('source_sha') and
        ready.get('vm')==VM and record.get('invariants')==prepared.get('invariants') and
        guest.get('identity',{}).get('boot_id')==ready.get('boot_id') and
        ready.get('boot_id')!=marker.get('after_boot_id') and
        guest.get('status')=='networkless_boot_component_verified',
        'readiness_requires_the_bound_third_normal_boot')
    for phase in (record,prepared):
        proof=phase.get('guest',{})
        common.need(proof.get('schema')==GUEST_SCHEMA and proof.get('source_sha')==record['source_sha'] and
            proof.get('step_sha256')==phase.get('worker_sha256')==record.get('worker_sha256') and
            all(proof.get(key)is False for key in
                ('release_acceptance','installed_auto_acceptance','native39_acceptance')),
            'third_boot_guest_generation_differs')
    before=prepared['guest']['identity'];after=guest['identity']
    common.need(before['boot_id']==marker['after_boot_id'] and
        before['journal_boot_ids']==[marker['before_boot_id'].replace('-',''),marker['after_boot_id'].replace('-','')] and
        guest['owner']==prepared['guest']['owner'],'marker_or_image_generation_changed')
    worker_spec=importlib.util.spec_from_file_location('third_boot_chain_check',HERE/'initrd-normal-boot-guest-r40.py')
    worker=importlib.util.module_from_spec(worker_spec);worker_spec.loader.exec_module(worker)
    worker.check_boot_chain(before,after)
    return ready['boot_id']


def require_profile(root,marker,ready):
    """Runtime admission requires both the phase chain and completed driver."""
    boot=verify_phase_chain(root,marker,ready);root=Path(root)
    raw=required_private(root/'initrd-normal-boot-r40.driver.json');driver=json.loads(raw)
    attest=json.loads(required_private(phase_record(root,'attest')))
    need=common.need
    need(driver.get('schema')=='aegis_r40_third_boot_driver_v1'and
        driver.get('status')=='third_normal_boot_attested'and
        driver.get('vm')==VM==marker['vm']and driver.get('source_sha')==marker['source_sha']and
        driver.get('binding_sha256')==marker['binding_sha256']and
        driver.get('before_boot_id')==marker['after_boot_id']and driver.get('after_boot_id')==boot and
        driver.get('marker_record_sha256')==common.sha(required_private(root/'marker-profile-r21.attest.json'))and
        driver.get('invariants')==attest.get('invariants')and
        driver.get('driver_sha256')==common.sha((HERE/'run-initrd-normal-boot-r40.py').read_bytes())and
        all(driver.get(k)is False for k in('release_acceptance','native39_acceptance','installed_auto_acceptance')),
        'complete_third_boot_orchestration_required')
    for name in('prepare','reboot','attest'):
        need(driver.get('phase_sha256',{}).get(name)==common.sha(required_private(phase_record(root,name))),
             'driver_phase_custody_changed')
    return boot


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase',choices=('prepare','reboot','attest'));parser.add_argument('--binding',required=True)
    args=parser.parse_args();binding=common.load_binding(args.binding)
    common.need(binding['vm']==VM,'fresh_r40_only_never_reuse_a_closed_attempt')
    root=Path(binding['run_root']);target=phase_record(root,args.phase)
    common.need(not target.exists(),'unique_boot_phase_receipt_required')
    record=dict(schema=SCHEMA,phase=args.phase,vm=VM,source_sha=binding['source_sha'],
        binding_sha256=binding['_sha256'],release_acceptance=False,native39_acceptance=False)
    try:
        worker,files=bound_source(binding)
        common.common_running_gates(binding,1800)
        identity,phase_a=marker_identity(binding)
        known=root/'marker-profile-r21.known_hosts'
        common.need(common.sha(known.read_bytes())==phase_a['known_hosts_sha256'],'known_hosts_changed')
        values=dict(checkout=binding['guest_checkout'],source_sha=binding['source_sha'],files=files)
        record['marker_record_sha256']=common.sha(common.private_file(root/'marker-profile-r21.attest.json'))
        record['invariants']=common.lima_invariants(binding)
        if args.phase=='prepare':values['marker_identity']=identity
        else:
            raw=common.private_file(phase_record(root,'prepare'));prepared=json.loads(raw)
            common.need(prepared.get('status')=='networkless_initrd_reboot_pending' and
                prepared.get('source_sha')==binding['source_sha'] and
                prepared.get('binding_sha256')==binding['_sha256'] and
                prepared.get('invariants')==record['invariants'],'bound_boot_preparation_required')
            values['prepared']=prepared['guest'];record['prepared_record_sha256']=common.sha(raw)
        if args.phase=='reboot':
            common.need(common.free_bytes()>=common.BOOT_FLOOR,'data_below45gib_before_normal_reboot')
        # Use the same pinned-key, fresh SSH transport; the filenames and
        # receipts are distinct from every earlier marker phase.
        argv=common.ssh_argv(binding,known,False)+[common.remote_command(args.phase,values)]
        stdout=root/(PREFIX+args.phase+'.stdout');stderr=root/(PREFIX+args.phase+'.stderr')
        with stdout.open('xb')as out,stderr.open('xb')as err:
            process=subprocess.run(argv,input=worker,stdout=out,stderr=err,timeout=650 if args.phase=='prepare'else 180)
        raw=common.private_file(stdout);receipt=guest_receipt(raw,args.phase,common.sha(worker))
        wanted={'prepare':'networkless_initrd_reboot_pending','reboot':'normal_reboot_requested',
            'attest':'networkless_boot_component_verified'}[args.phase]
        common.need(receipt.get('status')==wanted and
            process.returncode in ((0,255)if args.phase=='reboot'else(0,)), 'boot_guest_phase_refused')
        common.need(receipt.get('final')is (False if args.phase=='reboot'else True),'boot_guest_phase_completion_differs')
        common.need(common.lima_invariants(binding)==record['invariants'],'guest_disk_or_lima_identity_changed')
        record.update(status=wanted,guest=receipt,worker_sha256=common.sha(worker),
            stdout_sha256=common.sha(raw),stderr_sha256=common.sha(common.private_file(stderr)))
    except Exception as error:
        record.update(status='refused',reason=str(error)[:300],stop=common.signed_stop(binding))
        common.put_json(target,record);print(json.dumps(record));raise SystemExit(1)
    common.put_json(target,record);print(json.dumps(record))


if __name__=='__main__':main()
