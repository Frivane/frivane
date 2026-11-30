#!/usr/bin/env python3
"""Synthetic migration invariants: no owner fabrication or silent pin renewal."""
import copy
from datetime import datetime,timezone
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC=importlib.util.spec_from_file_location('migrate_exceptions',Path(__file__).with_name('migrate-public-exceptions-v2.py'))
M=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(M)


class Migration(unittest.TestCase):
    def data(self):
        data={'schema':'aegis-public-tree-exceptions/1','approved_ipv4':['9.9.9.9'],
            'binary_files':{},'fixture_files':{},'vendored_roots':{}}
        rows=[{'section':'approved_ipv4','selector':'9.9.9.9','issues':[],'pending_owner_confirmation':False}]
        return data,rows

    def test_pending_result_preserves_scope_but_cannot_pass_the_v2_gate(self):
        data,rows=self.data();before=copy.deepcopy(data)
        result=M.migrate(data,[],rows)
        self.assertEqual(data,before)
        self.assertEqual(result['approved_ipv4'],data['approved_ipv4'])
        self.assertIsNone(result['reviews']['approved_ipv4']['9.9.9.9']['owner'])
        self.assertIsNone(result['reviews']['approved_ipv4']['9.9.9.9']['expiry'])
        with self.assertRaises(M.GATE.GateError):M.GATE._exceptions(result,[])

    def test_only_explicit_valid_review_data_can_complete_and_expiry_never_renews(self):
        data,rows=self.data();now=datetime(2030,1,1,tzinfo=timezone.utc)
        reviews={section:{} for section in M.AUDIT.SECTIONS}
        reviews['approved_ipv4']['9.9.9.9']={'owner':'synthetic-consenting-reviewer','expiry':'2030-02-01T00:00:00Z',
            'reason':'Synthetic resolver selector is confined to the isolated packet test.'}
        result=M.migrate(data,[],rows,reviews,now=now)
        self.assertEqual(result['reviews'],reviews)
        reviews['approved_ipv4']['9.9.9.9']['expiry']='2029-01-01T00:00:00Z'
        with self.assertRaises(M.GATE.GateError):M.migrate(data,[],rows,reviews,now=now)

    def test_pending_model_entry_is_neither_approved_nor_removed_even_with_review_input(self):
        data,rows=self.data();name=M.AUDIT.PENDING[1]
        data['binary_files'][name]='a'*64
        rows.append({'section':'binary_files','selector':name,'issues':[],'pending_owner_confirmation':True})
        result=M.migrate(data,[],rows)
        self.assertEqual(result['binary_files'][name],'a'*64)
        self.assertIsNone(result['reviews']['binary_files'][name]['owner'])
        with self.assertRaises(ValueError):M.migrate(data,[],rows,{})

    def test_audit_reports_stale_and_absent_scope_without_changing_them(self):
        with tempfile.TemporaryDirectory() as directory:
            tree=Path(directory).resolve();(tree/'fixture.txt').write_text('ordinary public text')
            data={'schema':'aegis-public-tree-exceptions/1','approved_ipv4':[],
                'binary_files':{'absent.bin':'a'*64},'vendored_roots':{},
                'fixture_files':{'fixture.txt':{'sha256':'b'*64,'classes':['private-key-form']}}}
            before=copy.deepcopy(data)
            rows=M.AUDIT.inventory(tree,['fixture.txt'],data,[])
            self.assertTrue(any('excluded-from-candidate' in r['issues'] for r in rows))
            self.assertTrue(any('stale-digest-do-not-auto-renew' in r['issues'] for r in rows))
            self.assertEqual(data,before)

    def test_pretty_result_round_trips_without_duplicate_keys(self):
        data,rows=self.data();result=M.migrate(data,[],rows)
        self.assertEqual(json.loads(M.formatted(result)),result)

    def test_candidate_must_match_a_successful_export_report(self):
        M.check_binding({'status':'PASS','commit':'a'*40},'a'*40)
        for report in [{'status':'FAIL','commit':'a'*40},{'status':'PASS','commit':'b'*40}]:
            with self.assertRaises(ValueError):M.check_binding(report,'a'*40)

    def test_output_never_overwrites_a_control_or_prior_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'control.json';path.write_text('retained original')
            with self.assertRaises(FileExistsError):M.write_new(path,{'replacement':True})
            self.assertEqual(path.read_text(),'retained original')


if __name__=='__main__':unittest.main()
