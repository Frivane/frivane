#!/usr/bin/env python3
"""Read-only recovery of copied Source A outputs after the exact R3 collector path error."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

if sys.flags.optimize:
    raise SystemExit('optimized_python_refused')
os.umask(0o077)
REPO=Path('/private/tmp/aegis-reviewer_a-guard-20261029')
SOURCE='97fdbc92a6dacec15ab95876e6410956d1dc5f6a'
REVIEW=Path('/private/tmp/aegis-source-a-review-97fdbc92-r1.json')
REVIEW_SHA='3e9e46356c3faffc7a1db08325c28151b19fead508d3d38a074b463464f82036'
B=Path('/private/tmp/aegis-linux-delivery-build-97fdbc92-r3')
OUT=Path('/private/tmp/aegis-linux-delivery-execution-97fdbc92-r3')
META=Path('/private/tmp/aegis-linux-lifecycle-metadata-execution-97fdbc92-r3')
X=Path('/private/tmp/aegis-linux-delivery-input-execution-97fdbc92-r3')
SUMMARY_SHA='38b3986b4a2397f1577986a9019d2a66ca1453116f4ca77309976a1ae22b457f'
HELPER_SHA='69f75a2849b11eb110f3df28d9dbaf635a88f64b6875142876f2d817d7bd4521'
META_SHA='97d59f1640aba4b4aeaf1e9a03cf5fe6559b15bee2773290f8785961d3bfa6d9'
CONTAINER_ID='fa58e71ec71c98a4b8e865d1c28a2f8ff5a7b1377c4ae519f9c4e2c3d505b817'
IMAGE='sha256:dad47ecf3724325ca3b28bf7acdf8b47e5dd59d54c32c45168251863c6dcc0c5'
NAME='/reviewer_a-linux-release-97fdbc92-r3'
UPSTREAM='0.3.50'

def need(ok,why):
    if not ok: raise RuntimeError(why)
def digest(path,limit=512<<20):
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink==1 and 0<before.st_size<=limit,'artifact_type_owner_size')
    h=hashlib.sha256()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        held=os.fstat(fd)
        need((held.st_dev,held.st_ino,held.st_size,held.st_mtime_ns,held.st_ctime_ns)==
             (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns),'artifact_open_race')
        while block:=os.read(fd,1<<20):h.update(block)
        after=os.fstat(fd)
    finally:os.close(fd)
    for key in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns'):
        need(getattr(before,key)==getattr(after,key)==getattr(path.lstat(),key),'artifact_generation_changed')
    return h.hexdigest()
def json_pin(path,pin):
    need(digest(path,1<<20)==pin,'receipt_sha_changed')
    return json.loads(path.read_bytes())
def git(args):
    q=subprocess.run(['/usr/bin/git',*args],cwd=REPO,capture_output=True,timeout=20,check=True)
    return q.stdout

def ar_data(path):
    with path.open('rb') as f:
        need(f.read(8)==b'!<arch>\n','deb_magic')
        names=[]; data=None
        while head:=f.read(60):
            need(len(head)==60 and head[58:60]==b'`\n','ar_header')
            name=head[:16].decode('ascii').strip().rstrip('/')
            size=int(head[48:58].decode('ascii'))
            need(0<size<256<<20 and name not in names,'ar_member_size_or_duplicate')
            raw=f.read(size);need(len(raw)==size,'ar_short_member')
            if size%2:need(len(f.read(1))==1,'ar_padding')
            names.append(name)
            if name=='data.tar.xz':data=raw
        need(names==['debian-binary','control.tar.xz','data.tar.xz'] and data is not None,'deb_member_roster')
    return data

def package_assets(package,review):
    expected={row['path']:row for row in review['package_root_assets'].values()}
    found={}
    with tarfile.open(fileobj=io.BytesIO(ar_data(package)),mode='r:xz') as archive:
        for member in archive:
            name=member.name.removeprefix('./')
            if name not in expected:continue
            need(name not in found and member.isfile() and member.uid==member.gid==0,'deb_asset_type_owner_duplicate')
            row=expected[name]
            need(member.mode&0o777==row['mode'] and member.size<=1<<20,'deb_asset_mode_size')
            content=archive.extractfile(member).read()
            need(len(content)==member.size and hashlib.sha256(content).hexdigest()==row['sha256'],'deb_asset_hash')
            found[name]=row['sha256']
    need(set(found)==set(expected),'deb_assets_missing')
    return found

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--operator-commit',required=True)
    args=parser.parse_args()
    need(re.fullmatch('[0-9a-f]{40}',args.operator_commit) and git(['rev-parse','HEAD']).decode().strip()==args.operator_commit and not git(['status','--porcelain']),'operator_commit_or_dirty')
    rel=Path(__file__).resolve().relative_to(REPO).as_posix()
    need(Path(__file__).read_bytes()==git(['show',args.operator_commit+':'+rel]),'operator_not_committed')
    review=json_pin(REVIEW,REVIEW_SHA)
    need(review['source_commit']==SOURCE and review['review_status']=='source_only_go' and review['debian_revision']==102 and len(review['package_root_assets'])==9,'review_identity')
    summary=json_pin(B/'summary.json',SUMMARY_SHA)
    helper=json_pin(B/'helper-contracts.json',HELPER_SHA)
    metadata=json_pin(META/'summary.json',META_SHA)
    need(summary['source_commit']==SOURCE and summary['review_manifest_sha256']==REVIEW_SHA and summary['error']=={'kind':'FileNotFoundError','reason':"[Errno 2] No such file or directory: '/private/tmp/aegis-linux-delivery-execution-97fdbc92-r3/aegis-package-root-0.3.50-linux-aarch64/etc/systemd/system'"},'exact_collector_failure')
    need(summary['delivery']==str(OUT) and summary['metadata_successor']==str(META) and summary['image']==IMAGE and summary['container']==NAME.lstrip('/') and summary['container_stopped_pid0'] is True and summary['closure_error'] is None,'collector_scope')
    steps={row['label']:row['returncode'] for row in summary['steps']}
    need(len(steps)==len(summary['steps']) and all(steps.get(k)==0 for k in ('run','copy-delivery','copy-metadata','closure-object','stop','state')),'copy_or_run_incomplete')
    need(helper['schema']=='aegis_linux_existing_helper_contracts_v1' and helper['source_commit']==SOURCE and helper['suite_count']==17 and helper['tests_run']==343 and helper['skipped']==helper['errors']==helper['failures']==0 and helper['complete'] is True and helper['runtime']['euid']==0 and helper['runtime']['machine']=='aarch64' and helper['runtime']['sys_platform']=='linux' and helper['runtime']['libc']=='glibc 2.39' and helper['runtime']['run_distinct_from_varlib'] is True,'helper_contracts')
    suites=helper['suites']
    need(len(suites)==17 and len(set(helper['suite_names']))==17 and
         [row['name'] for row in suites]==helper['suite_names'] and
         sum(row['tests_run'] for row in suites)==343 and
         all(row['tests_run']>0 and row['errors']==row['failures']==row['skipped']==0 and row['load_error'] is None for row in suites),'helper_suite_roster')
    need(metadata['source_sha']==SOURCE and metadata['compiler_commands']==0 and metadata['versions']==['0.3.50-102','0.3.50-103'] and metadata['roles']==['client','server'],'metadata_scope')
    need(digest(X/'source.tar')==summary['source_archive_sha256'] and digest(B/'source-file-manifest.json',1<<20)==summary['source_manifest_sha256'] and digest(X/'source.pack')==summary['source_pack_sha256'],'source_archive_custody')
    log=(B/'run.stderr').read_text()
    need('Finished `dev` profile' in log and 'Finished `release` profile' in log and 'error: could not compile' not in log,'compiler_receipt')
    held=json.loads((B/'closure-object.stdout').read_bytes())
    need(len(held)==1 and held[0]['Id']==CONTAINER_ID and held[0]['Name']==NAME and held[0]['Image']==IMAGE and held[0]['State']['Status']=='exited' and held[0]['State']['Pid']==0 and held[0]['State']['ExitCode']==0 and held[0]['Config']['Labels']['aegis.source']==SOURCE and held[0]['Config']['Labels']['aegis.attempt']=='97fdbc92-r3','original_container_closure')
    q=subprocess.run(['docker','inspect','--type','container',CONTAINER_ID],capture_output=True,timeout=20,check=True)
    now=json.loads(q.stdout)
    need(len(now)==1 and now[0]['Id']==CONTAINER_ID and now[0]['Name']==NAME and now[0]['Image']==IMAGE and now[0]['State']['Status']=='exited' and now[0]['State']['Pid']==0 and now[0]['State']['ExitCode']==0 and now[0]['Config']['Labels']['aegis.source']==SOURCE and now[0]['Config']['Labels']['aegis.attempt']=='97fdbc92-r3','fresh_container_stopped_pid0')
    bundle=OUT/'aegis-0.3.50-linux-aarch64'
    build=json.loads((bundle/'bundle.manifest.json').read_bytes())
    client=json.loads((bundle/'client-build-record.json').read_bytes())
    need(build['git_sha']==SOURCE and build['target_triple']=='aarch64-unknown-linux-gnu' and build['version']==UPSTREAM and client['source_revision']==SOURCE and client['target_triple']=='aarch64-unknown-linux-gnu' and client['requested_features']==['chrome-like-quic','chrome-like-tls','raw-socket'] and client['default_features'] is True and set(client['resolved_root_features'])=={'default','chrome-like-quic','chrome-like-tls','raw-socket'},'bundle_build_identity')
    identities={'source_commit':SOURCE,'source_review_sha256':REVIEW_SHA,'platform':'ubuntu-noble-arm64-glibc2.39','client_features':client['requested_features'],'client_elf_sha256':digest(bundle/'bin/aegis-client'),'server_elf_sha256':digest(bundle/'bin/aegis-server'),'admin_elf_sha256':digest(bundle/'bin/aegis-measure'),'revisions':{},'metadata_successor_distinct_code':False}
    need(client['binary_sha256']==identities['client_elf_sha256'] and digest(OUT/'aegis-client-0.3.50-linux-aarch64/bin/aegis-client')==identities['client_elf_sha256'],'elf_identity')
    for revision,root in ((102,OUT),(103,META/'revision-103')):
        hashes={role:digest(root/f'aegis-{role}_{UPSTREAM}-{revision}_arm64.deb') for role in ('client','server')}
        need(metadata['admission'][str(revision)]['package_sha256']==hashes['client'] and metadata['admission'][str(revision)]['production_signed_client_package'] is True,'package_admission')
        identities['revisions'][str(revision)]=hashes
    receipts=list((META/'revision-103').glob('repack-*/receipt.json'))
    need(len(receipts)==2,'repack_receipts')
    seen=set()
    for path in receipts:
        row=json.loads(path.read_bytes());role=row['role']
        need(role in ('client','server') and role not in seen and row['source_sha256']==identities['revisions']['102'][role] and row['output_sha256']==identities['revisions']['103'][role] and row['all_other_members_equal'] is True and row['member_count']>0 and row['old_version']=='0.3.50-102' and row['new_version']=='0.3.50-103' and row['changed_control_members']==(['DEBIAN/control','DEBIAN/postrm','DEBIAN/prerm'] if role=='client' else ['DEBIAN/control']) and row['scriptlet_mutation_scope']==('package_version_literal_only' if role=='client' else 'none'),'repack_binding')
        seen.add(role)
    need(seen=={'client','server'},'repack_roles')
    pkgroot=OUT/'aegis-package-root-0.3.50-linux-aarch64/rootfs'
    assets={}
    for name,row in review['package_root_assets'].items():
        path=pkgroot/row['path']
        for parent in (pkgroot,*path.parents):
            if parent==pkgroot.parent:break
            info=parent.lstat();need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),'package_root_parent')
        info=path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==row['mode'] and digest(path,1<<20)==row['sha256'],'package_root_asset')
        assets[name]={'path':row['path'],'sha256':row['sha256'],'mode':row['mode']}
    for root in (OUT,META/'revision-103'):
        need(package_assets(root/f'aegis-client_{UPSTREAM}-{102 if root==OUT else 103}_arm64.deb',review)=={row['path']:row['sha256'] for row in review['package_root_assets'].values()},'deb_payload_assets')
    identities['package_root_terminal_assets']=assets
    target=Path('/private/tmp/aegis-linux-delivery-build-97fdbc92-r3-recovery-r1')
    need(not target.exists(),'recovery_attempt_exists')
    target.mkdir(mode=0o700)
    parent=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)
    payload={'schema':'aegis_canonical_linux_batch_artifact_recovery_v1','source_commit':SOURCE,'operator_commit':args.operator_commit,'failed_summary_sha256':SUMMARY_SHA,'helper_contracts_sha256':HELPER_SHA,'metadata_summary_sha256':META_SHA,'source_review_sha256':REVIEW_SHA,'identities':identities,'build_and_metadata_copied':True,'source_a_artifacts_verified':True,'installed_acceptance':False,'native39_acceptance':False,'release_acceptance':False}
    raw=(json.dumps(payload,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(target/'artifact-recovery.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(raw)
        while view:view=view[os.write(fd,view):]
        os.fsync(fd)
    finally:os.close(fd)
    d=os.open(target,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
    print(json.dumps({'artifact_recovery_sha256':hashlib.sha256(raw).hexdigest(),'artifact_recovery':str(target/'artifact-recovery.json'),'installed_acceptance':False},sort_keys=True))

if __name__=='__main__':main()
