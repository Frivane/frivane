#!/usr/bin/env python3
"""Parameterized installed-wide collection; packet readers decide each cell.

The caller starts independently bounded, ready-bound observers before the
baseline. This module retains their full-frame output even after a refusal.
No Mac clock comparison or automatic accepted-cell claim is introduced.
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import types
import time
import uuid


def collect(cycle,window):
 O=cycle.evidence;R=cycle.repo
 a=window['capture'];fixture=window['fixture'];custody=window['custody'];mode=window['mode']
 assert mode in ('full-wide-tun','wide-redirect-safe')
 local=O/('cycle-'+mode+'-evidence-'+uuid.uuid4().hex);local.mkdir(mode=0o700)
 def ssh(role):
  config=cycle.plan['guest_ssh_config'] if role=='client' else window['server_ssh_config']
  alias=cycle.plan.get('guest_alias','aegis-wide28') if role=='client' else window['server_alias']
  return ['ssh','-T','-F',config,'-oBatchMode=yes','-oConnectTimeout=6','-oControlMaster=no','-oControlPath=none',alias]
 c=types.SimpleNamespace(SSH=ssh('client'),arm=lambda _label:cycle.arm());server=ssh('server')
 rec={'package_producer':custody['source_commit'],'source_commit':cycle.plan['operator_source_commit'],
      'collector_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
      'mode':mode,'local':str(local),'accepted_cells':0,'subchecks':[]}
 dest=O/('cycle-cases-'+uuid.uuid4().hex+'.json')
 def save():dest.write_text(json.dumps(rec,indent=2))
 def remote(role,code,t=35):
  p=subprocess.run((c.SSH if role=='client'else server)+['python3 -I -B -'],input=code.encode(),capture_output=True,timeout=t)
  if p.returncode:rec['last_refusal']={'role':role,'rc':p.returncode,'stderr_sha256':hashlib.sha256(p.stderr).hexdigest()};save();raise RuntimeError('remote refused')
  return json.loads(p.stdout)
 def fetch(role,path,limit=65536):
  v=remote(role,"import pathlib,base64,hashlib,json;p=pathlib.Path(%r);b=p.read_bytes();assert len(b)<=%r;print(json.dumps({'b64':base64.b64encode(b).decode(),'sha':hashlib.sha256(b).hexdigest()}))"%(path,limit));raw=base64.b64decode(v['b64']);assert hashlib.sha256(raw).hexdigest()==v['sha'];return raw

 def run(role,name,args,t=35):
  root=fixture['stage']if role=='server'else a['clientstage'];pin=fixture['files_sha256'][name]if role=='server'else a['tools_sha256'][name]
  return remote(role,"import pathlib,hashlib,subprocess,json;p=pathlib.Path(%r);assert hashlib.sha256(p.read_bytes()).hexdigest()==%r;r=subprocess.run(['python3','-I','-B',str(p)]+%r,capture_output=True,timeout=%r);assert r.returncode==0,(r.returncode,hashlib.sha256(r.stderr).hexdigest());print(r.stdout.decode())"%(root+'/'+name,pin,args,t),t+15)

 def put(name,raw):
  pin=hashlib.sha256(raw).hexdigest();v=remote('client',"import pathlib,os,base64,hashlib,json;p=pathlib.Path(%r);b=base64.b64decode(%r);assert hashlib.sha256(b).hexdigest()==%r;fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.write(fd,b);os.fsync(fd);os.close(fd);print(json.dumps({'staged':True}))"%(a['clientstage']+'/'+name,base64.b64encode(raw).decode(),pin));return a['clientstage']+'/'+name,pin
 activecode="import pathlib,subprocess,hashlib,json,tomllib,stat\nD=DATA;b=pathlib.Path('/usr/local/bin/aegis-client');assert hashlib.sha256(b.read_bytes()).hexdigest()==D['client'];p=pathlib.Path('/var/lib/aegis-auto/control/generation.json');i=p.lstat();assert stat.S_ISREG(i.st_mode)and i.st_uid==0 and i.st_nlink==1 and stat.S_IMODE(i.st_mode)==0o600;raw=p.read_bytes();seal=json.loads(raw);report=seal['report'];assert seal['schema']=='aegis_auto_v2_generation_v1'and seal['report_sha256']==hashlib.sha256(json.dumps(report,separators=(',',':'),ensure_ascii=False).encode()).hexdigest();stage=report['stage']['path'];r=subprocess.run([str(b),'auto-inspect-active-stage',stage],capture_output=True,timeout=50);assert r.returncode==0;live=json.loads(r.stdout)\nfor k in ('stage','input','terminal'):assert live[k]==report[k]\nassert live['stage']['mode']==D['mode']and live['stage']['phase']=='finalized'and live['main']['active_verified']and live['guardian']['active_verified']and live['published_paths']['current_verified'];assert live['input']['candidate_sha256']==D['client'];assert live['terminal']['boot_id']==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip();cfg=pathlib.Path('/etc/aegis/client/aegis.toml');v=tomllib.loads(cfg.read_text());st=cfg.lstat();assert stat.S_ISREG(st.st_mode)and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o027\nassert v['ingress']['primary']=='wide'and v['ingress']['wide']['enabled']and v['ingress']['wide']['ipv6_tun_carried']is(D['mode']=='full-wide-tun')\nfor target,key in (('/usr/local/lib/aegis/helpers/lib/aegis_auto_witness_topology.py','scripts/lib/aegis_auto_witness_topology.py'),('/usr/local/lib/aegis/helpers/lib/aegis_auto_capture_topology.py','scripts/lib/aegis_auto_capture_topology.py'),('/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py','scripts/lib/aegis_installer_auto_v2.py')):\n leaf=pathlib.Path(target);meta=leaf.lstat();assert stat.S_ISREG(meta.st_mode)and meta.st_uid==meta.st_gid==0 and meta.st_nlink==1 and stat.S_IMODE(meta.st_mode)==0o500 and hashlib.sha256(leaf.read_bytes()).hexdigest()==D['source_files'][key]\nunit=live['terminal']['private_unit'];facts=dict(line.split('=',1)for line in subprocess.check_output(['systemctl','show',unit,'-pMainPID','-pControlPID','-pActiveState','-pSubState','-pInvocationID','-pStatusText'],timeout=5).decode().splitlines());assert facts['ActiveState']=='active'and facts['SubState']=='running'and facts['ControlPID']=='0'and facts['StatusText']=='Ingress workers ready'and facts['InvocationID']==live['terminal']['invocation_id'];pid=int(facts['MainPID']);assert pid==live['main']['main_pid']and hashlib.sha256(pathlib.Path('/proc',str(pid),'exe').read_bytes()).hexdigest()==D['client'];assert pathlib.Path('/proc',str(pid),'cgroup').read_text()=='0::/system.slice/'+unit+'\\n'\nfixed=dict(line.split('=',1)for line in subprocess.check_output(['systemctl','show','aegis-client.service','-pMainPID','-pControlPID','-pActiveState','-pNeedDaemonReload'],timeout=5).decode().splitlines());assert fixed=={'MainPID':'0','ControlPID':'0','ActiveState':'inactive','NeedDaemonReload':'no'}\nprint(json.dumps({'native_inspection_sha256':hashlib.sha256(r.stdout).hexdigest(),'seal_sha256':hashlib.sha256(raw).hexdigest(),'config_sha256':hashlib.sha256(cfg.read_bytes()).hexdigest(),'pool':v['ingress']['wide'].get('dns_preview_fake_ip_pool','198.18.0.0/15'),'boot':live['terminal']['boot_id'],'private_unit':live['terminal']['private_unit'],'candidate_sha256':D['client'],'source':D['producer']}))\n".replace('DATA',repr({'client':custody['files'][2]['sha256'],'mode':mode,'producer':custody['source_commit'],'source_files':window['source_files']}))
 def mark(role):
  return remote(role,"import pathlib,time,socket,json;s=pathlib.Path('/proc/self/ns/net').stat();print(json.dumps({'wall_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),'boot':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'netns_dev':s.st_dev,'netns_inode':s.st_ino,'eth0_ifindex':socket.if_nametoindex(%r),'lo_ifindex':socket.if_nametoindex('lo')}))"%('enp0s1'if role=='client'else'eth0'))
 try:
  save();rec['active_before']=remote('client',activecode,65);save();base=(O/window['baseline_result']).read_bytes();(local/'baseline.json').write_bytes(base);(local/'ready.json').write_bytes((O/window['ready_file']).read_bytes());basepath,_=put('baseline-cell-'+uuid.uuid4().hex+'.json',base);selector=subprocess.check_output(['git','show',rec['source_commit']+':scripts/qa/fullwide-endpoints/select_case.py']);selectorpath,selectorpin=put('select-case-'+uuid.uuid4().hex+'.py',selector)
  run('server','fixture_liveness.py',['sample','--label',a['label']+'-before']);(local/'fixture-before.json').write_bytes(fetch('server','/root/b03-fixture-r4/fixture-liveness-'+a['label']+'-before.json'))
  singles=[];bounds={}
  for i,basecheck in enumerate(json.loads(base)['checks']):
   if i%3==0:
    c.arm('product-subchecks-'+str(i))
   label=basecheck['label'];bound={'server_before':mark('server')};output='/root/b03-cycle-'+uuid.uuid4().hex+'-'+label;args=['--source',a['clientstage']+'/mode_probes.py','--source-sha',a['tools_sha256']['mode_probes.py'],'--label',label,'--baseline-full',basepath,'--','--mode',mode,'--ready',a['client_ready'],'--wide-config','/etc/aegis/client/aegis.toml','--preview-pool',rec['active_before']['pool'],'--output',output]
   # One client SSH brackets the same fixed selector and reads its bounded
   # result. Host-local timestamps and outer server SSH ordering remain exact;
   # no Mac time or shared-clock assumption enters the packet reader.
   code="import pathlib,subprocess,hashlib,json,time,socket,base64\ndef stamp():\n s=pathlib.Path('/proc/self/ns/net').stat();return {'wall_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),'boot':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'netns_dev':s.st_dev,'netns_inode':s.st_ino,'eth0_ifindex':socket.if_nametoindex('enp0s1'),'lo_ifindex':socket.if_nametoindex('lo')}\np=pathlib.Path(%r);assert hashlib.sha256(p.read_bytes()).hexdigest()==%r;before=stamp();r=subprocess.run(['python3','-I','-B',str(p)]+%r,capture_output=True,timeout=25);after=stamp();raw=pathlib.Path(%r).read_bytes();assert len(raw)<=65536;print(json.dumps({'rc':r.returncode,'stderr_sha256':hashlib.sha256(r.stderr).hexdigest(),'client_before':before,'client_after':after,'result_b64':base64.b64encode(raw).decode(),'result_sha256':hashlib.sha256(raw).hexdigest()}))"%(selectorpath,selectorpin,args,output+'/result.json')
   result=remote('client',code,40);bound.update(client_before=result['client_before'],client_after=result['client_after'],server_after=mark('server'));raw=base64.b64decode(result['result_b64'],validate=True);assert hashlib.sha256(raw).hexdigest()==result['result_sha256'];(local/('single-'+label+'.json')).write_bytes(raw);single=json.loads(raw);assert single['mode']==mode and single['total_checks']==len(single['checks'])==1 and single['checks'][0]['label']==label;assert single['source_sha256']==a['tools_sha256']['mode_probes.py']and single['ready_sha256']==a['ready_sha256']and single['installed_socks_config_sha256']==rec['active_before']['config_sha256'];bound.update(probe_result_sha256=hashlib.sha256(raw).hexdigest(),selector_source_sha256=selectorpin,probe_rc=result['rc']);bounds[label]=bound;singles.append(single);rec['subchecks'].append({'label':label,'rc':result['rc'],'application_policy_check':single['checks'][0]['application_policy_check']});save();print(json.dumps(rec['subchecks'][-1]),flush=True)
  products=dict(singles[0],checks=[row for single in singles for row in single['checks']],total_checks=sum(v['total_checks']for v in singles),passed_application_policy_checks=sum(v['passed_application_policy_checks']for v in singles),observed_expected_cases=sum(v['observed_expected_cases']for v in singles),selector_source_sha256=selectorpin,actual_single_case_results_sha256={name:hashlib.sha256((local/('single-'+name+'.json')).read_bytes()).hexdigest()for name in bounds});(local/'probes.json').write_text(json.dumps(products,indent=2));(local/'check-bounds.json').write_text(json.dumps(bounds,indent=2));run('server','fixture_liveness.py',['sample','--label',a['label']+'-after','--prior-label',a['label']+'-before']);(local/'fixture-after.json').write_bytes(fetch('server','/root/b03-fixture-r4/fixture-liveness-'+a['label']+'-after.json'));rec['active_after']=remote('client',activecode,65)
  for k in('seal_sha256','config_sha256','boot','private_unit','candidate_sha256'):assert rec['active_after'][k]==rec['active_before'][k]
 except Exception as error:
  rec['refusal_class']=type(error).__name__;save();raise
 finally:
  failures=[]
  for role,path,uplink in [('client',a['client_ready'],'enp0s1'),('server','/root/b03-fixture-r4/echo-ready.json','eth0')]:
   try:
    run(role,'packet_observer.py',['seal','--role',role,'--label',a['label'],'--ready',path,'--uplink',uplink],45)
    for name,target,limit in [('observer.json',role+'-observer.json',65536),('sealed.json',role+'-seal.json',65536),('traffic.pcap',role+'.pcap',67108864)]: (local/target).write_bytes(fetch(role,'/root/b03-packets-r4-'+a['label']+'/'+name,limit))
   except Exception as error:
    failures.append({'role':role,'error_class':type(error).__name__});rec['seal_failures']=failures;save()
  rec['captured']=all((local/(role+'.pcap')).is_file() for role in ('client','server'));save()
 if failures:raise RuntimeError('paired observer seal incomplete')
 print(json.dumps({'completed_application_collection':True,'local':str(local),'accepted_cells':0}),flush=True)
 return rec


def prepare_window(cycle, window):
    O = cycle.evidence
    R = cycle.repo
    d = window['fixture']
    clientstage = '/root/b03-ops-fixture-r4'
    label = window['label']
    output = '/root/b03-cycle-baseline-' + uuid.uuid4().hex
    c = types.SimpleNamespace(SSH=['ssh', '-T', '-F', cycle.plan['guest_ssh_config'], '-oBatchMode=yes', '-oConnectTimeout=6', cycle.plan.get('guest_alias', 'aegis-wide28')], arm=lambda _: cycle.arm())
    c.arm('baseline-before-activation')
    server = ['ssh', '-T', '-F', window['server_ssh_config'], '-oBatchMode=yes', '-oConnectTimeout=6', window['server_alias']]
    record = {'label': label, 'source_commit': d['source_commit'], 'package_producer': window['custody']['source_commit'], 'clientstage': clientstage, 'baseline_output': output, 'steps': []}

    def remote(role, code, bound=40):
        ssh = c.SSH if role == 'client' else server
        r = subprocess.run(ssh + ['python3 -I -B -'], input=code.encode(), capture_output=True, timeout=bound)
        record['steps'].append({'role': role, 'rc': r.returncode, 'stderr_sha256': hashlib.sha256(r.stderr).hexdigest()})
        (O / window['baseline_progress']).write_text(json.dumps(record, indent=2))
        assert r.returncode == 0, (role, r.returncode, hashlib.sha256(r.stderr).hexdigest())
        return json.loads(r.stdout)

    def fetch(role, path, limit):
        v = remote(role, 'import pathlib,json,base64,hashlib; p=pathlib.Path(' + repr(path) + ');raw=p.read_bytes();assert len(raw)<=' + str(limit) + ";print(json.dumps({'b64':base64.b64encode(raw).decode(),'sha256':hashlib.sha256(raw).hexdigest()}))")
        raw = base64.b64decode(v['b64'])
        assert hashlib.sha256(raw).hexdigest() == v['sha256']
        return raw
    ready = fetch('server', '/root/b03-fixture-r4/echo-ready.json', 65536)
    (O / window['ready_file']).write_bytes(ready)
    record['ready_sha256'] = hashlib.sha256(ready).hexdigest()
    record['ready'] = json.loads(ready)
    client_ready = clientstage + '/echo-ready-cell-' + d['id'] + '.json'
    record['client_ready'] = client_ready
    files = {name: subprocess.check_output(['git', 'show', d['source_commit'] + ':scripts/qa/fullwide-endpoints/' + name]) for name in ('mode_probes.py', 'packet_observer.py')}
    payload = {name: base64.b64encode(raw).decode() for name, raw in files.items()}
    hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}
    payload[pathlib.Path(client_ready).name] = base64.b64encode(ready).decode()
    hashes[pathlib.Path(client_ready).name] = record['ready_sha256']
    record['tools_sha256'] = hashes
    code = "import pathlib,os,base64,hashlib,json,stat\nroot=pathlib.Path(ROOT);root.mkdir(mode=0o700,exist_ok=True);item=root.lstat();assert item.st_uid==0 and stat.S_IMODE(item.st_mode)==0o700\nfor name,body in FILES.items():\n p=root/name;raw=base64.b64decode(body);assert hashlib.sha256(raw).hexdigest()==HASHES[name]\n if p.exists():\n  item=p.lstat();assert stat.S_ISREG(item.st_mode)and item.st_uid==0 and item.st_nlink==1 and stat.S_IMODE(item.st_mode)==0o600 and p.read_bytes()==raw;continue\n fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n with os.fdopen(fd,'wb')as f:f.write(raw);f.flush();os.fsync(f.fileno())\nprint(json.dumps({'staged':True}))\n".replace('ROOT', repr(clientstage)).replace('FILES', repr(payload)).replace('HASHES', repr(hashes))
    remote('client', code)
    for role, ready_path, uplink in [('server', '/root/b03-fixture-r4/echo-ready.json', 'eth0'), ('client', client_ready, 'enp0s1')]:
        root = d['stage'] if role == 'server' else clientstage
        code = "import pathlib,subprocess,hashlib,json;p=pathlib.Path(%r);assert hashlib.sha256(p.read_bytes()).hexdigest()==%r;r=subprocess.run(['python3','-I','-B',str(p),'start','--role',%r,'--label',%r,'--ready',%r,'--uplink',%r],capture_output=True,timeout=20);assert r.returncode==0;print(r.stdout.decode())" % (root + '/packet_observer.py', d['files_sha256']['packet_observer.py'], role, label, ready_path, uplink)
        remote(role, code, 30)
    record['captures_started_before_probes'] = True
    (O / window['capture_file']).write_text(json.dumps(record, indent=2))
    time.sleep(0.3)
    code = "import pathlib,subprocess,json,hashlib;p=pathlib.Path(%r);assert hashlib.sha256(p.read_bytes()).hexdigest()==%r;r=subprocess.run(['python3','-I','-B',str(p),'--mode','baseline','--ready',%r,'--output',%r],capture_output=True,timeout=115);print(json.dumps({'rc':r.returncode,'stdout_sha256':hashlib.sha256(r.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(r.stderr).hexdigest()}))" % (clientstage + '/mode_probes.py', hashes['mode_probes.py'], client_ready, output)
    record['run'] = remote('client', code, 125)
    raw = fetch('client', output + '/result.json', 65536)
    (O / window['baseline_result']).write_bytes(raw)
    v = json.loads(raw)
    record['checks'] = v['total_checks']
    record['passed'] = v['passed_application_policy_checks']
    record['observed_expected_cases'] = v['observed_expected_cases']
    (O / window['baseline_receipt']).write_text(json.dumps(record, indent=2))
    print(json.dumps({k: record[k] for k in ('label', 'checks', 'passed', 'observed_expected_cases', 'run')}), flush=True)
    assert v['total_checks'] == v['passed_application_policy_checks'] == v['observed_expected_cases'] == 12
    return record
