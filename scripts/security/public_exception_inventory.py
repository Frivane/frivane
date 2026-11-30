"""Read-only evidence for removal candidates; never approve, repin or delete."""
import hashlib
import importlib.util
import os
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('inventory_gate',Path(__file__).with_name('check-public-source-tree.py'))
GATE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(GATE)
SECTIONS=('approved_ipv4','binary_files','fixture_files','vendored_roots','approved_domains')
PENDING=('binary_files','landing/assets/models/scheme.glb')


def read_file(path):
    fd=GATE._open_absolute(GATE._safe_absolute(str(path)),directory=False)
    try:return GATE._read_bounded(fd,GATE.MAX_VERIFIED_FILE_BYTES)[0]
    finally:os.close(fd)


def inventory(tree,manifest,controls,domains):
    manifest=GATE._manifest_paths(manifest)
    observed={name:set() for name in ('approved_ipv4','approved_domains')}
    file_facts={};vendors={}
    for root,pin in controls.get('vendored_roots',{}).items():
        name=root+'/UPSTREAM.json'
        if name in manifest:
            raw=read_file(tree/name)
            if hashlib.sha256(raw).hexdigest()==pin:vendors[root]=GATE._vendored_record(raw)
    for name in sorted(manifest):
        raw=read_file(tree/name);digest=hashlib.sha256(raw).hexdigest()
        text=None
        try:text=raw.decode('utf-8')
        except UnicodeError:pass
        classes=GATE.credential_classes(text) if text is not None else set()
        ordinary=name not in controls.get('binary_files',{})
        for root,(upstream,local) in vendors.items():
            if name.startswith(root+'/'):
                sub=name[len(root)+1:]
                if sub in upstream and sub not in local and upstream[sub]==digest:ordinary=False
        observed['approved_ipv4'].update(GATE.ipv4_forms(name))
        if ordinary and text is not None:
            observed['approved_ipv4'].update(GATE.ipv4_forms(text))
            observed['approved_domains'].update(GATE.domain_forms(text))
        if name in controls.get('fixture_files',{}) or name in controls.get('binary_files',{}) or name.endswith('/UPSTREAM.json'):
            plain=text is not None and all(ord(c)>=32 and ord(c)!=127 or c in '\n\r\t' for c in text)
            file_facts[name]={'sha256':digest,'classes':sorted(classes),'plain_text':plain,'bytes':len(raw)}
    rows=[]
    for section in SECTIONS:
        selectors=domains if section=='approved_domains' else controls.get(section,{})
        for selector in sorted(selectors):
            issues=[];expected=controls.get(section,{}).get(selector) if isinstance(controls.get(section),dict) else None
            name=selector+'/UPSTREAM.json' if section=='vendored_roots' else selector
            fact=file_facts.get(name)
            if section in observed:
                if selector not in observed[section]:issues.append('not-observed-in-scanned-scope')
            elif name not in manifest:issues.append('excluded-from-candidate')
            elif fact:
                pin=expected['sha256'] if section=='fixture_files' else expected
                if pin!=fact['sha256']:issues.append('stale-digest-do-not-auto-renew')
                if section=='fixture_files' and not set(expected['classes'])<=set(fact['classes']):
                    issues.append('listed-credential-class-no-longer-detected')
                if section=='binary_files' and fact['plain_text'] and fact['bytes']<=GATE.MAX_FILE_BYTES:
                    issues.append('binary-admission-may-be-replaced-by-text-scan')
            rows.append({'section':section,'selector':selector,'issues':issues,
                'pending_owner_confirmation':(section,selector)==PENDING,
                'expected':expected,'observed':fact})
    return rows


def draft_reason(row):
    section,selector=row['section'],row['selector']
    basis={'approved_ipv4':'Exact network-syntax selector; retain only for the observed public protocol or synthetic fixture use',
        'approved_domains':'Exact public host-context selector; review its observed documentation/vendor/fixture purpose',
        'binary_files':'Exact binary content pin; verify asset provenance, distribution rights and unchanged bytes',
        'fixture_files':'Exact synthetic credential-shape fixture pin and class scope; never admit live credentials',
        'vendored_roots':'Exact UPSTREAM metadata pin; only byte-identical recorded upstream files may bypass heuristics'}[section]
    return basis+': '+selector+'. Draft rationale, not a human approval.'
