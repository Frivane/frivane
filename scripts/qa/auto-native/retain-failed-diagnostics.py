#!/usr/bin/env python3
"""Copy explicit current-run QA build/stage evidence only; no recursive collection."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--attempt', required=True)
    parser.add_argument('--runner-uid', required=True)
    parser.add_argument('--destination', required=True)
    args=parser.parse_args()
    if not re.fullmatch('[0-9]+',args.run_id) or not re.fullmatch('[0-9]+',args.attempt) or not re.fullmatch('[0-9]+',args.runner_uid):
        raise RuntimeError('exact_numeric_current_run_required')
    prefix='/tmp/aegis-auto-'+args.run_id+'-'+args.attempt
    dst=Path(args.destination)
    dst.mkdir(mode=0o700,exist_ok=False)
    cases={'preflight':['root-readiness.stdout','root-readiness.stderr','root-readiness.receipt.json','lane-stage-complete.json'],
      'supervisors':[label+ext for label in ['original-causal','successor-five'] for ext in ['.stdout','.stderr','.receipt.json']]+['lane-stage-complete.json'],
      'build-receipts':['local-cargo-target-tmpfs.stdout','local-cargo-target-tmpfs.stderr',
                        'local-cargo-target-tmpfs.receipt.json',
                        'locked-all-feature-explicit-native-build.stdout','locked-all-feature-explicit-native-build.stderr','locked-all-feature-explicit-native-build.receipt.json','lane-stage-complete.json'],
      'build':['cargo-build.stdout','cargo-build.stderr','cargo-client-build.stdout','cargo-client-build.stderr',
               'head-timestamp.stdout','head-timestamp.stderr',
               'cargo-server-build.stdout','cargo-server-build.stderr',
               'build-record.json','server-source-closure.json',
               'compiled-test-elf-admission.json','compiled-client-elf-admission.json',
               'compiled-server-elf-admission.json',
               'provision-receipt.json','local-target-tmpfs.json'],
      'lists':['actual-compiled-lists49.stdout','actual-compiled-lists49.stderr','actual-compiled-lists49.receipt.json','lane-stage-complete.json'],
      'lists-actual-lists':['actual-all-list.stdout','actual-all-list.stderr','actual-ignored-list.stdout','actual-ignored-list.stderr','complete.json'],
      'provision':['source-built-installed-payloads.stdout','source-built-installed-payloads.stderr',
                   'source-built-installed-payloads.receipt.json','lane-stage-complete.json'],
      'native':['exact-root-filesystem39.stdout','exact-root-filesystem39.stderr','exact-root-filesystem39.receipt.json','lane-stage-complete.json']}
    retained=[]
    for stage,names in cases.items():
        root=Path(prefix+'-'+stage)
        if not root.exists(): continue
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode&0o077 or info.st_uid not in (0,int(args.runner_uid)):
            raise RuntimeError('owned_current_run_private_directory_required')
        for name in names:
            p=root/name
            if not p.exists():continue
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                info=os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid not in (0,int(args.runner_uid)) or info.st_size>64*1024*1024:
                    raise RuntimeError('bounded_regular_current_run_evidence_required')
                raw=stream.read(64*1024*1024+1)
            if len(raw)!=info.st_size:raise RuntimeError('evidence_generation_changed')
            target=dst/(stage+'--'+name)
            with target.open('xb') as output:output.write(raw)
            retained.append({'name':target.name,'sha256':hashlib.sha256(raw).hexdigest()})
    with (dst/'retained-allowlist.json').open('x') as output:json.dump({'retained':retained,'native_raw_outputs_collected':False,'release_acceptance':False},output)


if __name__=='__main__':main()
