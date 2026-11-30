#!/usr/bin/env python3
"""Run mandatory semantic mutants in fresh Python processes, never on hosts."""

# Explicit synthetic endpoints for these offline source contracts.
import runpy as _fleet_runpy
from pathlib import Path as _FleetPath
_fleet_root = next(p for p in _FleetPath(__file__).resolve().parents
                   if (p / 'scripts/tests/fleet_fixture_env.py').is_file())
_fleet_import = _fleet_runpy.run_path(str(_fleet_root / 'scripts/tests/fleet_fixture_env.py'))[
    'install'](globals(), extra={'AEGIS_FLEET_INFRA_6_HOST': '203.0.113.216'})

import argparse,hashlib,io,json,os,pathlib,signal,subprocess,sys,time,types,unittest
ROOT=pathlib.Path(__file__).resolve().parents[2]
SPECS={
 'postroute_removed':('aegis_auto_guard_policy','("postroute", "postrouting", 2147483647, "drop")','("fixture_missing", "postrouting", 2147483647, "drop")'),
 'postroute_accept':('aegis_auto_guard_policy','("postroute", "postrouting", 2147483647, "drop")','("postroute", "postrouting", 2147483647, "accept")'),
 'allow_mark_and_queue':('aegis_auto_foreign_policy',"    elif name == 'counter':","    elif name in ('mangle','queue'):\n        return\n    elif name == 'counter':"),
 'skip_save_crosscheck':('aegis_auto_foreign_policy',"need(actual == xtchains[family], 'nft/save chain inventory differs')","need(True, 'nft/save chain inventory differs')"),
 'skip_legacy':('aegis_auto_foreign_policy','        parse_save(raw, legacy=True)','        pass'),
 'ignore_enobufs':('aegis_auto_foreign_monitor',"                # assessment; none can be treated as 'no events'.\n                next_poll = 0\n","                # assessment; none can be treated as 'no events'.\n                pass\n"),
 'trailing_debounce':('aegis_auto_foreign_monitor','                    rewatch = True\n            if event_deadline is None:\n','                    rewatch = True\n            if True:\n'),
 'ignore_disarmed_stop':('aegis_auto_foreign_monitor',"if state()[1]['armed']=='0':return","if False:return"),
 'skip_udev_allowlist':('aegis_initrd_policy',"need(name.rsplit('/', 1)[-1] in UDEV, 'unknown initrd udev rule')","need(True, 'unknown initrd udev rule')"),
 'skip_netconsole':('aegis_initrd_policy',"'/sys/module/netconsole', '/sys/kernel/config/netconsole'","'/sys/module/fixture-none', '/sys/kernel/config/fixture-none'"),
 'skip_token_detector':('aegis_initrd_policy',"need(not metadata.get('tokens'), 'unknown: token-bound encrypted root')","need(True, 'unknown: token-bound encrypted root')"),
 'skip_boot_gate':('aegis_initrd_policy',"        verify_boot_identity(kernel, result['initrd_sha256'], marker)","        pass"),
 'backup_in_boot':('aegis_initrd_policy',"BACKUP = Path('/var/lib/aegis-install/boot-backup')","BACKUP = Path('/boot/aegis-boot-backup')"),
}
PATTERNS=('test_auto_guard_policy.py','test_auto_foreign_policy.py','test_auto_foreign_monitor.py','test_initrd_policy.py')

def child(name):
 signal.alarm(90);sys.path.insert(0,str(ROOT/'scripts/lib'))
 if name!='baseline':
  module,before,after=SPECS[name];path=ROOT/'scripts/lib'/(module+'.py');source=path.read_text();assert source.count(before)==1,(name,'mutation anchor count')
  changed=source.replace(before,after);compiled=compile(changed,str(path),'exec',dont_inherit=True)
  obj=types.ModuleType(module);obj.__file__=str(path);sys.modules[module]=obj;exec(compiled,obj.__dict__)
 suite=unittest.TestSuite(unittest.defaultTestLoader.discover(str(ROOT/'scripts/tests'),pattern=p) for p in PATTERNS)
 log=io.StringIO();r=unittest.TextTestRunner(stream=log,verbosity=0).run(suite)
 print(json.dumps({'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'log_sha256':hashlib.sha256(log.getvalue().encode()).hexdigest(),'failing_cases':[str(t) for t,_ in r.failures+r.errors]}))

def main():
 p=argparse.ArgumentParser();p.add_argument('--child',choices=('baseline',*SPECS));p.add_argument('--output',type=pathlib.Path);a=p.parse_args()
 if a.child:child(a.child);return
 assert a.output is not None and not a.output.exists();rows=[];base=None
 for name in ('baseline',*SPECS):
  start=time.monotonic();r=subprocess.run([sys.executable,'-I','-B',str(pathlib.Path(__file__).resolve()),'--child',name],capture_output=True,timeout=100)
  assert r.returncode==0,(name,'child failed before a complete test result',r.stderr[-1000:])
  # Tests may print synthetic receipts; the final line is our strict result.
  v=json.loads(r.stdout.splitlines()[-1]);v.update(name=name,seconds=round(time.monotonic()-start,4))
  if base is None:
   assert v['tests']>50 and v['failures']==v['errors']==0,v;base=v
  else:assert v['tests']==base['tests'] and v['skipped']==base['skipped'] and v['failures']+v['errors']>0,('surviving mutant',v)
  rows.append(v)
  a.output.write_text(json.dumps({'all_mutants_killed':len(rows)==len(SPECS)+1,'baseline':base,'mutants':rows[1:]},indent=2)+'\n')
 print(json.dumps({'baseline_tests':base['tests'],'baseline_skips':base['skipped'],'mutants_killed':len(rows)-1,'mutants_total':len(SPECS)}))


_fleet_import.stop()

if __name__=='__main__':main()
