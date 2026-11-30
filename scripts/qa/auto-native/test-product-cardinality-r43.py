#!/usr/bin/env python3
"""Execute the real three production count guards, without pin writes or VM."""
import ast
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT=Path(__file__).resolve().parents[3]
QA='scripts/qa/auto-native/'
CONTROLLER='scripts/security/run-installer-auto-native-ci-r10.py'


def call_reason(node,function,reason):
    return isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id==function and any(
        isinstance(v,ast.Constant)and v.value==reason for v in node.args)


def guard(name):
    tree=ast.parse((ROOT/name).read_text());nodes=[]
    for n in ast.walk(tree):
        if name.endswith('renew-pins-r10.py') and isinstance(n,ast.Expr)and call_reason(n.value,'require','source_roster_count_changed'):nodes.append(n)
        if name.endswith('validate-cohort-r10.py')and isinstance(n,ast.Assert)and isinstance(n.test,ast.Compare)and any(
            isinstance(v,ast.Call)and isinstance(v.func,ast.Name)and v.func.id=='len'and len(v.args)==1 and
            isinstance(v.args[0],ast.Name)and v.args[0].id=='expected'for v in ast.walk(n.test)):nodes.append(n)
        if name==CONTROLLER and isinstance(n,ast.If)and any(isinstance(v,ast.Expr)and
            call_reason(v.value,'refuse','whole_cohort_binding_required')for v in n.body):nodes.append(n)
    assert len(nodes)==1,(name,len(nodes))
    return compile(ast.Module(body=nodes,type_ignores=[]),name,'exec')


class ProductCardinality(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.controller=runpy.run_path(str(ROOT/CONTROLLER))
        cls.files=(QA+'renew-pins-r10.py',QA+'validate-cohort-r10.py',CONTROLLER)
        cls.modules=cls.controller['MODULES']
        cls.expected={'aegis-client/src/'+v+'.rs'for v in cls.modules}|set(cls.controller['EXTRAS'])
        assert len(cls.modules)==36 and len(cls.expected)==105

    def execute(self,name,expected):
        values=runpy.run_path(str(ROOT/name))
        values.update(modules=self.modules,names=self.modules,expected=expected,expected_cohort=expected,
            SOURCES=sorted(expected)+[CONTROLLER,'scripts/security/installer-auto-native-selection-r10.json'],
            selection={'source_pins':{v:'inert-hash-canary'for v in expected}})
        exec(guard(name),values)

    def test_complete_actual105_product_members_pass_all_real_guards(self):
        for name in self.files:
            with self.subTest(guard=name):self.execute(name,self.expected)

    def test_retained104_or_extra_members_cannot_be_current_product(self):
        for name in self.files:
            for values in(self.expected-{'scripts/lib/aegis_initrd_classic.py'},self.expected|{'unapproved.py'}):
                with self.subTest(guard=name,count=len(values)),self.assertRaises((RuntimeError,AssertionError)):
                    self.execute(name,values)

    def test_each_terminal_asset_is_mandatory_and_old96_is_historical_only(self):
        terminal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))['TERMINAL_ADDED']
        self.assertEqual(len(terminal),9)
        self.assertEqual(len(self.expected-terminal),96)
        for name in self.files:
            for missing in terminal:
                with self.subTest(guard=name,missing=missing),self.assertRaises((RuntimeError,AssertionError)):
                    self.execute(name,self.expected-{missing})

    def test_current105_selection_hashes_every_file_and_retains_original96_names(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        terminal=renewal['TERMINAL_ADDED']
        selection=json.loads((ROOT/'scripts/security/installer-auto-native-selection-r10.json').read_text())
        pins=selection['source_pins']
        self.assertEqual(set(pins),self.expected)
        self.assertEqual(len(pins),105)
        self.assertEqual(len(set(pins)-terminal),96)
        for name in sorted(self.expected):
            with self.subTest(source=name):
                self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),pins[name])
        # A changed digest or removed one of the nine current-only members is
        # never an alternative valid product pin set.
        altered=dict(pins)
        changed=sorted(terminal)[0]
        altered[changed]='0'*64
        self.assertNotEqual(altered,pins)
        del altered[changed]
        self.assertNotEqual(set(altered),self.expected)

    def test_only_exact_historical_rosters_qualify_for_migration(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        variants=renewal['historical_product_rosters'](self.expected)
        terminal=renewal['TERMINAL_ADDED']
        self.assertEqual(len(terminal),9)
        previous=self.expected-terminal-{'scripts/lib/aegis_initrd_classic.py'}
        self.assertEqual(len(self.expected-terminal),96)
        self.assertIn(previous,variants)
        self.assertIn(self.expected-terminal,variants)
        self.assertIn(self.expected,variants)
        self.assertNotIn((previous-{'install.sh'})|{'foreign.py'},variants)
        for roster in variants:
            self.assertTrue(roster<=self.expected)
            if roster not in (self.expected,self.expected-terminal):
                self.assertNotIn('scripts/lib/aegis_initrd_classic.py',roster)

    def test_every_r43_recipe_and_its_control_is_mandatory_custody(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        required=renewal['R43_FROZEN_RECIPES']
        self.assertEqual(len(required),10)
        for name in(QA+'validate-cohort-r10.py',QA+'prevm-kit-gate-r10.py'):
            self.assertEqual(required,runpy.run_path(str(ROOT/name))['R43_FROZEN_RECIPES'])
        # Explicit inert coverage canary, never a hash/body approval.
        canary={name:'0'*64 for name in required}
        renewal['require_r43_recipe_roster'](canary,canary)
        for missing in required:
            partial={k:v for k,v in canary.items()if k!=missing}
            for frozen,reviewed in((partial,canary),(canary,partial)):
                with self.subTest(missing=missing),self.assertRaises(RuntimeError):
                    renewal['require_r43_recipe_roster'](frozen,reviewed)


    def test_outer_pipeline_gate_and_both_controls_require_independent_custody(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        required=renewal['BATCH_FROZEN_RECIPES']
        self.assertEqual(required,{QA+name for name in (
            'run-local-batch-observer.py','test-local-batch-observer.py',
            'prevm-kit-gate-r10.py','test-prevm-kit-gate-r10.py',
            'test-cloud-init-marker-profile-r21.py')})
        for name in(QA+'validate-cohort-r10.py',QA+'prevm-kit-gate-r10.py'):
            self.assertEqual(required,runpy.run_path(str(ROOT/name))['BATCH_FROZEN_RECIPES'])
        # Membership canary only; real source hashes still need audit approval.
        canary={name:'0'*64 for name in required}
        renewal['require_batch_recipe_roster'](canary,canary)
        for missing in required:
            partial={k:v for k,v in canary.items()if k!=missing}
            for frozen,reviewed in((partial,canary),(canary,partial)):
                with self.subTest(missing=missing),self.assertRaises(RuntimeError):
                    renewal['require_batch_recipe_roster'](frozen,reviewed)


if __name__=='__main__':unittest.main()
