#!/usr/bin/env python3
"""Select one real case from the exact tracked probe implementation."""
import argparse,hashlib,importlib.util,json,os,pathlib,stat,sys
p=argparse.ArgumentParser();p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('--source-sha',required=True);p.add_argument('--label',required=True);p.add_argument('--baseline-full',type=pathlib.Path,required=True);p.add_argument('probe_args',nargs=argparse.REMAINDER);a=p.parse_args();assert os.geteuid()==0;os.umask(0o077)
m=a.source.lstat();assert stat.S_ISREG(m.st_mode)and m.st_uid==0 and not m.st_mode&0o022 and hashlib.sha256(a.source.read_bytes()).hexdigest()==a.source_sha
spec=importlib.util.spec_from_file_location('exact_tracked_mode_probes',a.source);probe=importlib.util.module_from_spec(spec);sys.modules[spec.name]=probe;spec.loader.exec_module(probe)
original=probe.cases
full=json.loads(a.baseline_full.read_bytes());rows=[v for v in full['checks']if v['label']==a.label];assert len(rows)==1 and full['total_checks']==full['passed_application_policy_checks']==12 and rows[0]['expected']=='response'and rows[0]['response_received']and rows[0]['application_policy_check']
def selected(ready):
 cases=[row for row in original(ready)if row[0]==a.label];assert len(cases)==1;return cases
probe.cases=selected
base=a.baseline_full.parent/(a.baseline_full.stem+'-one-'+a.label+'.json');assert not base.exists();value=dict(full,checks=rows,total_checks=1,passed_application_policy_checks=1,observed_expected_cases=1,derived_from_sha256=hashlib.sha256(a.baseline_full.read_bytes()).hexdigest());base.write_text(json.dumps(value));base.chmod(0o600)
args=a.probe_args[1:]if a.probe_args[:1]==['--']else a.probe_args;assert '--baseline'not in args
sys.argv=[str(a.source),*args,'--baseline',str(base)];raise SystemExit(probe.main())
