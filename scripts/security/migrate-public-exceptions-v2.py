#!/usr/bin/env python3
"""Prepare v2 review fields or validate supplied human reviews; never invent consent."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re

SPEC=importlib.util.spec_from_file_location('exception_inventory',Path(__file__).with_name('public_exception_inventory.py'))
AUDIT=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(AUDIT)
GATE=AUDIT.GATE


def migrate(legacy,domains,rows,reviews=None,now=None):
    if legacy.get('schema')!='aegis-public-tree-exceptions/1' or 'reviews' in legacy:
        raise ValueError('legacy-controls-required')
    result=copy.deepcopy(legacy);result['schema']=GATE.EXCEPTIONS_SCHEMA
    if reviews is None:
        result['description']='PENDING human review: structural v2 preparation only; null owner/expiry intentionally fail the publication gate.'
    result['reviews']={section:{} for section in AUDIT.SECTIONS}
    by_key={(row['section'],row['selector']):row for row in rows}
    for section in AUDIT.SECTIONS:
        selectors=domains if section=='approved_domains' else result.get(section,{})
        for selector in selectors:
            row=by_key[(section,selector)]
            result['reviews'][section][selector]={'owner':None,'expiry':None,'reason':AUDIT.draft_reason(row)}
    if reviews is not None:
        if AUDIT.PENDING[1] in result.get(AUDIT.PENDING[0],{}):
            raise ValueError('pending-landing-asset-needs-separate-owner-decision')
        result['reviews']=copy.deepcopy(reviews)
        GATE._exceptions(result,domains,now=now)
    return result


def formatted(value,level=0):
    space='  '*level
    if isinstance(value,dict) and any(isinstance(v,(dict,list)) for v in value.values()):
        return '{\n'+',\n'.join('  '+space+json.dumps(k)+': '+formatted(v,level+1) for k,v in value.items())+'\n'+space+'}'
    if isinstance(value,list) and any(isinstance(v,dict) for v in value):
        return '[\n'+',\n'.join('  '+space+json.dumps(v,sort_keys=True,ensure_ascii=False) for v in value)+'\n'+space+']'
    return json.dumps(value,sort_keys=True,ensure_ascii=False)


def load(path):
    raw=AUDIT.read_file(path)
    if len(raw)>4*1024*1024:raise ValueError('control-bound')
    return json.loads(raw,object_pairs_hook=GATE._reviews.unique_object)


def write_new(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as output:output.write(formatted(value)+'\n')


def check_binding(report,candidate):
    if report.get('status')!='PASS' or report.get('commit')!=candidate:
        raise ValueError('export-report-candidate-mismatch')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('exceptions-file','domains-file','tree','manifest-file','export-report','output','report'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--candidate-sha',required=True)
    parser.add_argument('--reviews-file',type=Path,help='actual human per-entry reviews; no generated owner/expiry defaults')
    args=parser.parse_args()
    try:
        if re.fullmatch('[0-9a-f]{40}',args.candidate_sha) is None:raise ValueError('candidate-sha')
        check_binding(load(args.export_report),args.candidate_sha)
        if args.output.exists() or args.report.exists() or args.output.resolve()==args.report.resolve():raise ValueError('output-exists')
        legacy=load(args.exceptions_file);domains=load(args.domains_file)
        rows=AUDIT.inventory(args.tree,load(args.manifest_file),legacy,domains)
        reviews=load(args.reviews_file) if args.reviews_file else None
        result=migrate(legacy,domains,rows,reviews)
        counts={section:sum(row['section']==section for row in rows) for section in AUDIT.SECTIONS}
        report={'schema':'aegis-public-tree-exception-migration-report/1','candidate_sha':args.candidate_sha,
            'status':'REVIEW_METADATA_VALIDATED_NOT_PUBLICATION_GO' if reviews else 'PENDING_HUMAN_REVIEW',
            'source_controls_sha256':hashlib.sha256(AUDIT.read_file(args.exceptions_file)).hexdigest(),
            'source_domains_sha256':hashlib.sha256(AUDIT.read_file(args.domains_file)).hexdigest(),
            'manifest_sha256':hashlib.sha256(AUDIT.read_file(args.manifest_file)).hexdigest(),
            'export_report_sha256':hashlib.sha256(AUDIT.read_file(args.export_report)).hexdigest(),
            'counts':counts,'total':len(rows),'owner_or_expiry_invented':False,
            'pending_owner_confirmation':[row for row in rows if row['pending_owner_confirmation']],
            'removal_candidates':[{'section':r['section'],'selector':r['selector'],'issues':r['issues']}
                for r in rows if r['issues'] and not r['pending_owner_confirmation']],
            'entries':rows}
        write_new(args.output,result);write_new(args.report,report)
        print(json.dumps({'status':report['status'],'selectors':len(rows),'counts':counts,
            'removal_or_repair_candidates':len(report['removal_candidates']),
            'pending_owner_confirmation':len(report['pending_owner_confirmation'])},sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,GATE.GateError):
        print('exception migration refused: input/review/output invalid; no approval manufactured')
        return 2


if __name__=='__main__':raise SystemExit(main())
