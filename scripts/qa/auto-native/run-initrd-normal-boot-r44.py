#!/usr/bin/env python3
"""R44 in-place-only third normal boot, before timing/readiness; never start a VM.

The canonical batch already requires its first watcher to continue through
the marker reboot. Older standalone stopped/restart marker paths are unchanged.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('r44_third_boot_phases',HERE/'initrd-normal-boot-profile-r44.py')
phase=importlib.util.module_from_spec(spec);spec.loader.exec_module(phase)
common=phase.common
SCHEMA='aegis_r44_third_boot_driver_v1'
NAME='initrd-normal-boot-r44.driver'
SELF='scripts/qa/auto-native/run-initrd-normal-boot-r44.py'


def bound(binding):
    phase.bound_source(binding)
    raw=subprocess.check_output(['git','-C',binding['source_root'],'show',binding['source_sha']+':'+SELF],timeout=15)
    common.need(raw==Path(__file__).read_bytes(),'committed_third_boot_driver_required')
    common.need(binding['vm']==phase.VM,'fresh_r44_only')


def log_bytes(binding):
    path=common.lima_dir(binding)/'ha.stderr.log';info=path.lstat()
    common.need(not path.is_symlink()and info.st_uid==os.getuid()and info.st_nlink==1 and
                info.st_size<=8<<20,'bounded_hostagent_log_required')
    raw=path.read_bytes();common.need(not raw or raw.endswith(b'\n'),'complete_hostagent_lines_required')
    return raw


def run_phase(binding,binding_path,name,bound_seconds):
    root=Path(binding['run_root']);stem=root/(NAME+'.'+name)
    out=Path(str(stem)+'.stdout');err=Path(str(stem)+'.stderr')
    with out.open('xb')as stdout,err.open('xb')as stderr:
        result=subprocess.run([sys.executable,'-I','-B',str(HERE/'initrd-normal-boot-profile-r44.py'),
            name,'--binding',str(binding_path)],stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=bound_seconds)
    common.need(result.returncode==0 and out.stat().st_size<=65536 and err.stat().st_size<=65536,
                'third_boot_phase_failed:'+name)
    raw=common.private_file(phase.phase_record(root,name));record=json.loads(raw)
    status={'prepare':'networkless_initrd_reboot_pending','reboot':'normal_reboot_requested',
            'attest':'networkless_boot_component_verified'}[name]
    common.need(record.get('schema')==phase.SCHEMA and record.get('status')==status and
        record.get('vm')==phase.VM and record.get('source_sha')==binding['source_sha']and
        record.get('binding_sha256')==binding['_sha256']and
        record.get('release_acceptance')is False and record.get('native39_acceptance')is False,
        'third_boot_phase_binding_changed')
    return record,common.sha(raw)


def reconnectable(error):
    if any(v in error for v in (b'IDENTIFICATION HAS CHANGED',b'Host key verification failed',b'Permission denied')):return False
    if re.fullmatch(rb'Connection to 127\.0\.0\.1 closed by remote host\.\r?\n',error):return True
    return any(v in error for v in (b'Connection refused',b'Connection timed out',
        b'Connection reset by peer',b'Connection closed by'))


def wait_changed_boot(binding,known,known_sha,before):
    root=Path(binding['run_root']);deadline=time.monotonic()+600
    for number in range(180):
        common.need(time.monotonic()<deadline,'third_boot_reconnect_timeout')
        common.common_running_gates(binding,1800)
        common.continuing_first_watcher(binding)
        common.need(common.sha(known.read_bytes())==known_sha,'known_hosts_changed')
        result=subprocess.run(common.ssh_argv(binding,known,False)+['/bin/cat /proc/sys/kernel/random/boot_id'],
            stdin=subprocess.DEVNULL,capture_output=True,timeout=12,env={**os.environ,'LC_ALL':'C'})
        common.need(len(result.stdout)<=128 and len(result.stderr)<=16384,'bounded_boot_probe_required')
        common.write_once(root/(NAME+'.probe-%03d.stdout'%number),result.stdout)
        common.write_once(root/(NAME+'.probe-%03d.stderr'%number),result.stderr)
        if result.returncode==0:
            value=result.stdout.decode().strip();common.need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value),'malformed_boot_probe')
            if value!=before:return value
        else:common.need(result.returncode==255 and reconnectable(result.stderr),'boot_probe_authentication_or_transport_refused')
        time.sleep(min(2,max(0,deadline-time.monotonic())))
    raise common.Refused('third_boot_probe_count_exceeded')


def load_completed(binding,restart):
    root=Path(binding['run_root']);record=json.loads(common.private_file(root/(NAME+'.json')))
    common.need(record.get('schema')==SCHEMA and record.get('status')=='third_normal_boot_attested'and
        record.get('vm')==phase.VM==binding['vm']and record.get('source_sha')==binding['source_sha']and
        record.get('binding_sha256')==binding['_sha256']and
        record.get('driver_sha256')==common.sha(Path(__file__).read_bytes())and
        record.get('before_boot_id')==restart.get('after_boot_id')and
        record.get('after_boot_id')!=record.get('before_boot_id')and
        all(record.get(k)is False for k in('release_acceptance','native39_acceptance','installed_auto_acceptance'))and
        record.get('marker_record_sha256')==common.sha(common.private_file(root/'marker-profile-r21.attest.json')),
        'completed_third_boot_driver_required')
    for name in('prepare','reboot','attest'):
        common.need(record['phase_sha256'].get(name)==common.sha(common.private_file(phase.phase_record(root,name))),
                    'driver_phase_custody_changed')
    common.need(record['invariants']==common.lima_invariants(binding),'driver_disk_or_config_changed')
    return record


def run(binding_path):
    binding=common.load_binding(binding_path);root=Path(binding['run_root']);bound(binding)
    target=root/(NAME+'.json')
    common.need(not target.exists()and not(root/(NAME+'.started.json')).exists()and
        all(not phase.phase_record(root,p).exists()for p in('prepare','reboot','attest')),
        'unique_third_boot_attempt_required')
    record=dict(schema=SCHEMA,vm=phase.VM,source_sha=binding['source_sha'],binding_sha256=binding['_sha256'],
        release_acceptance=False,native39_acceptance=False,installed_auto_acceptance=False,phase_sha256={},
        driver_sha256=common.sha(Path(__file__).read_bytes()))
    common.put_json(root/(NAME+'.started.json'),record)
    try:
        common.common_running_gates(binding,3900)
        common.continuing_first_watcher(binding)
        restart=common.load_record(binding,'restart','admitted_in_place_reboot')
        marker,phase_a=phase.marker_identity(binding)
        common.need(marker['boot_id']==restart['after_boot_id'],'attested_marker_boot_required')
        record.update(before_boot_id=marker['boot_id'],invariants=common.lima_invariants(binding),
            marker_record_sha256=common.sha(common.private_file(root/'marker-profile-r21.attest.json')))
        prepared,record['phase_sha256']['prepare']=run_phase(binding,binding_path,'prepare',700)
        raw=log_bytes(binding);prefix=dict(prefix_bytes=len(raw),prefix_sha256=common.sha(raw))
        _,record['phase_sha256']['reboot']=run_phase(binding,binding_path,'reboot',210)
        known=root/'marker-profile-r21.known_hosts'
        observed=wait_changed_boot(binding,known,phase_a['known_hosts_sha256'],marker['boot_id'])
        raw=log_bytes(binding);prefix.update(end_bytes=len(raw),end_sha256=common.sha(raw))
        record['hostagent_reboot_window']=prefix
        attested,record['phase_sha256']['attest']=run_phase(binding,binding_path,'attest',210)
        common.need(attested['guest']['identity']['boot_id']==observed,'attested_boot_differs_from_reconnect')
        # Only component-chain validation; the genuine signed readiness runs next.
        expected=dict(vm=phase.VM,source_sha=binding['source_sha'],boot_id=observed)
        original=json.loads(common.private_file(root/'marker-profile-r21.attest.json'))
        phase.verify_phase_chain(root,original,expected)
        common.continuing_first_watcher(binding)
        common.need(common.lima_invariants(binding)==record['invariants'],'third_boot_disk_or_config_changed')
        record.update(after_boot_id=observed,status='third_normal_boot_attested')
    except BaseException as error:
        record.update(status='refused',reason=str(error)[:300],stop=common.signed_stop(binding))
        common.put_json(target,record);raise
    common.put_json(target,record)
    return record


def main():
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--binding',required=True)
    args=parser.parse_args();print(json.dumps(run(args.binding)),flush=True)


if __name__=='__main__':main()
