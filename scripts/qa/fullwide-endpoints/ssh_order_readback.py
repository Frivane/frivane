"""Owner point23: capture-wide unique payloads; absence uses client-local time."""
import argparse,base64,hashlib,importlib.util,json,pathlib,re
R=pathlib.Path(__file__).resolve().parents[3]
s=importlib.util.spec_from_file_location('reader',R/'scripts/qa/fullwide-endpoints/packet_readback.py');r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
a=argparse.ArgumentParser();a.add_argument('--producer',required=True);a.add_argument('--base',type=pathlib.Path,required=True);a.add_argument('--cell',required=True,choices=('tcp4','udp4','dns4','tcp6','udp6','dns6'));a=a.parse_args();assert re.fullmatch('[0-9a-f]{40}',a.producer);p=a.base
readyraw=(p/'ready.json').read_bytes();ready,endpoints,filtersha=r.public_binding(readyraw)
products=json.loads((p/'probes.json').read_bytes());baseline=json.loads((p/'baseline.json').read_bytes());assert products['mode']in('full-wide-tun','wide-redirect-safe') and baseline['mode']=='baseline'
assert products['source_sha256']==baseline['source_sha256']==r.PROBE_SOURCE_SHA256
assert products['ready_sha256']==baseline['ready_sha256']==r.sha(readyraw)
assert products['total_checks']==baseline['total_checks']==12
assert baseline['passed_application_policy_checks']==12
assert len(products['checks'])==len(baseline['checks'])==12
expected={f'{t}{f}' for t in ('tcp','udp') for f in (4,6)}|{f'dns-{kind}{f}-{t}' for kind in ('fixture','real-AAAA') for f in (4,6) for t in ('tcp','udp')}
assert {v['label'] for v in products['checks']}=={v['label'] for v in baseline['checks']}==expected
packets={};observers={};seals={};raws={}
for role in ('client','server'):
 raw=(p/(role+'.pcap')).read_bytes();obsraw=(p/(role+'-observer.json')).read_bytes();obs=json.loads(obsraw);seal=json.loads((p/(role+'-seal.json')).read_bytes())
 assert obs['schema']=='aegis_b03_packet_observer_start_v2' and seal['schema']=='aegis_b03_packet_observer_seal_v2'
 assert obs['source_sha256']==r.OBSERVER_SOURCE_SHA256 and obs['role']==seal['role']==role
 assert obs['runtime_max_seconds']==1200 and seal['observer_sha256']==r.sha(obsraw)
 assert obs['ready_sha256']==seal['ready_sha256']==r.sha(readyraw)
 assert obs['ready_expires_unix']==seal['ready_expires_unix']==ready['expires_unix']
 assert obs['filter_sha256']==seal['filter_sha256']==filtersha
 assert obs['endpoint_addresses']==seal['endpoint_addresses']==sorted(endpoints)
 for key in ('boot_id','pid','start_ticks','invocation_id','netns_dev','netns_inode','lo_ifindex','eth0_ifindex','physical_interface_name','started_before','started_after'):assert obs[key]==seal[key],key
 assert obs['physical_interface_name']==('enp0s1'if role=='client'else'eth0')
 assert obs['eth0_ifindex']>0 and obs['lo_ifindex']>0 and obs['eth0_ifindex']!=obs['lo_ifindex']
 assert seal['inactive_and_no_jobs'] and seal['pcap_sha256']==r.sha(raw) and seal['pcap_bytes']==len(raw)
 counts=seal['tcpdump_counters'];assert counts['dropped_by_kernel']==0 and counts['captured']==seal['pcap_packets']==r.pcap_count(raw)>0 and counts['received_by_filter']>=counts['captured']
 packets[role]=list(r.packets(raw,endpoints));observers[role]=obs;seals[role]=seal;raws[role]=raw
 assert all(v['ifindex'] is not None and v['outgoing'] is not None for v in packets[role])
# Fixture readbacks independently bind PID1, birth, namespace and module source.
fraw=(p/'fixture-before.json').read_bytes();before=json.loads(fraw);after=json.loads((p/'fixture-after.json').read_bytes())
for v in (before,after):
 assert v['schema']=='aegis_b03_fixture_liveness_v1' and v['source']=='independent_fixture_pid1_pidfd_readback' and v['accepted_cells']==0
 assert v['source_sha256']==r.FIXTURE_LIVENESS_SHA256 and v['fixture_source_sha256']==r.FIXTURE_SOURCE_SHA256 and v['fixture_operator_sha256']==r.FIXTURE_OPERATOR_SHA256
 assert v['record_sha256']['echo-ready.json']==r.sha(readyraw)
 assert v['boot_id']==observers['server']['boot_id'] and v['netns_inode']==observers['server']['netns_inode'] and v['netns_dev']==observers['server']['netns_dev']
 assert (v['lo_ifindex'],v['eth0_ifindex'])==(observers['server']['lo_ifindex'],observers['server']['eth0_ifindex'])
 assert v['identity']['unit']=='aegis-b03-fixture-r4-echo.service' and v['identity']['pid']>1 and v['identity']['birth']>0
 assert v['ready_expires_unix']*10**9>v['after']['wall_ns']
for k in ('source_sha256','fixture_source_sha256','fixture_operator_sha256','boot_id','netns_dev','netns_inode','lo_ifindex','eth0_ifindex','identity','record_sha256','ready_expires_unix','binding'):assert before[k]==after[k],k
assert after['prior_liveness_sha256']==r.sha(fraw)
assert observers['server']['started_after']['wall_ns']<before['before']['wall_ns']<before['after']['wall_ns']<after['before']['wall_ns']<after['after']['wall_ns']<seals['server']['stopped_before']['wall_ns']
assert before['after']['monotonic_ns']<after['before']['monotonic_ns']
client=packets['client'];server=packets['server'];ci=observers['client']['eth0_ifindex'];si=observers['server']['eth0_ifindex'];lo=observers['server']['lo_ifindex'];rows=[]
bases={v['label']:v for v in baseline['checks']}
assert max(v['end_unix_ns'] for v in baseline['checks'])<min(v['start_unix_ns'] for v in products['checks'])
selected=[v for v in products['checks'] if v['label']==a.cell or a.cell.startswith('dns') and v['label'].startswith('dns-') and v['family']==int(a.cell[-1])]
assert len(selected)==(4 if a.cell.startswith('dns') else 1)
marks=json.loads((p/'check-bounds.json').read_bytes())
assert set(marks)=={v['label']for v in products['checks']}
for product in selected:
 base=bases[product['label']];assert base['expected']=='response'and base['response_received']and base['application_policy_check']
 for v in (base,product):
  assert v['start_unix_ns']<v['end_unix_ns']and r.sha(base64.b64decode(v['request_base64'],validate=True))==v['request_sha256']and v['address']in endpoints
  endpoint=ready['probes'][('dns'+str(v['family']))if v['label'].startswith('dns-')else v['label']]
  assert(v['address'],v['port'])==(endpoint['address'],endpoint['port'])
 want=('candidate_block'if products['mode']=='wide-redirect-safe'and(product['family']==6 or product['label']=='udp4')else'local_preview'if product['label']=='dns-fixture4-udp'else'response')
 assert product['expected']==want and base['request_sha256']!=product['request_sha256']
 assert(base['address'],base['port'],base['transport'])==(product['address'],product['port'],product['transport'])
 cr,cp=r.matches(client,base,ci,True,False);sr,sp=r.matches(server,base,si,False,True);assert r.reverse_match(cr,cp)and r.reverse_match(sr,sp),'direct_baseline_missing'
 bounds=marks[product['label']]
 for role in ('client','server'):
  left,right=bounds[role+'_before'],bounds[role+'_after'];assert left['boot']==right['boot']==observers[role]['boot_id']and left['monotonic_ns']<right['monotonic_ns']and left['wall_ns']<right['wall_ns']
  assert left['netns_inode']==right['netns_inode']==observers[role]['netns_inode']and left['netns_dev']==right['netns_dev']==observers[role]['netns_dev']
  assert observers[role]['started_after']['wall_ns']<left['wall_ns']<right['wall_ns']<seals[role]['stopped_before']['wall_ns']
 assert bounds['client_before']['wall_ns']<=product['start_unix_ns']<product['end_unix_ns']<=bounds['client_after']['wall_ns']
 physical=[v for v in client if v['ifindex']==ci and v['transport']==product['transport']and bounds['client_before']['wall_ns']<=v['unix_ns']<=bounds['client_after']['wall_ns']and((v['dst']==product['address']and v['dport']==product['port'])or(v['src']==product['address']and v['sport']==product['port']))]
 assert not physical,'endpoint_packet_on_client_physical'
 leaked,_=r.matches(client,product,ci);assert not leaked,'product_nonce_on_client_physical'
 server_window=[v for v in server if bounds['server_before']['wall_ns']<=v['unix_ns']<=bounds['server_after']['wall_ns']]
 arrival,replies=r.matches(server_window,product,lo)
 if want=='response':
  assert product['response_received']and product['application_policy_check']and r.reverse_match(arrival,replies),'relay_response_missing'
 else:
  flows=[v for v in server_window if v['transport']==product['transport']and((v['dst']==product['address']and v['dport']==product['port'])or(v['src']==product['address']and v['sport']==product['port']))]
  assert not flows,'blocked_or_preview_endpoint_flow_on_server'
  anywhere=[item for interface in {v['ifindex']for v in server}for item in r.matches(server,product,interface)[0]];assert not anywhere,'blocked_or_preview_nonce_anywhere_on_server'
  if want=='local_preview':assert product['response_received']and product['application_policy_check']and product['local_preview_only']
  else:assert not product['response_received']and product['candidate_block_observed']
 rows.append({'label':product['label'],'expected':want,'packet_candidate_satisfies_policy':True,'client_physical_endpoint_packets':0,'request_sha256':product['request_sha256'],'baseline_direct_both_hosts':True,'host_local_ssh_brackets_verified':True,'relay_loopback_request_and_reply':want=='response','server_endpoint_absence_verified':want!='response'})
v={'source_commit':a.producer,'method':'Owner p23 SSH ordering; capture-wide distinct payloads and reverse tuples; per-check client/server absence bracketed by SSH and measured solely on each host','clock_250ms_gate_applied':False,'check_bounds_sha256':r.sha((p/'check-bounds.json').read_bytes()),'selector_source_sha256':products['selector_source_sha256'],'observations':rows,'client_pcap_sha256':r.sha(raws['client']),'server_pcap_sha256':r.sha(raws['server']),'operator_sha256':r.sha(pathlib.Path(__file__).read_bytes()),'accepted_cells':0,'formal_independent_endurance_gates_closed':False}
v['cell']=a.cell
with (p/('packet-review-'+a.cell+'.json')).open('x') as f:json.dump(v,f,indent=2);f.write('\n')
print(json.dumps({'checks':len(rows),'packet_diagnostic_pass':True,'clock_250ms_gate_applied':False}))
