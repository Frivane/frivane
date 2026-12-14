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
SETTLE={'scripts/lib/aegis-device-guard-ruleset-settle.sh'}
SOCKS={'aegis-client/src/profile_auto_socks.rs'}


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
        cls.boot={name for name in cls.controller['EXTRAS'] if name.startswith('aegis-boot-policy/')}
        cls.expected={'aegis-client/src/'+v+'.rs'for v in cls.modules}|set(cls.controller['EXTRAS'])
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        cls.libc=renewal['LIBC_EDITIONS_ADDED']
        classic=renewal['CLASSIC_EDITIONS_ADDED']
        cloud=renewal['CLOUD_INERT_ADDED']
        cls.snapshot=renewal['SNAPSHOT_EDITIONS_ADDED']
        cls.linux_fs=renewal['LINUX_FS_ADDED']
        assert (len(cls.libc),len(classic),len(cloud),len(cls.snapshot),len(cls.linux_fs))==(4,3,24,5,2)
        cls.added=cls.libc|classic|cloud|cls.snapshot|cls.linux_fs
        assert len(cls.added)==38 and cls.added<=cls.expected
        cls.predecessor=cls.expected-cls.added
        assert len(cls.modules)==37 and len(cls.expected)==272
        assert len(cls.predecessor)==234
        assert SETTLE<=cls.expected

    def execute(self,name,expected):
        values=runpy.run_path(str(ROOT/name))
        values.update(modules=self.modules,names=self.modules,expected=expected,expected_cohort=expected,
            SOURCES=sorted(expected)+[CONTROLLER,'scripts/security/installer-auto-native-selection-r10.json'],
            selection={'source_pins':{v:'inert-hash-canary'for v in expected}})
        exec(guard(name),values)

    def test_complete_current_product_members_pass_all_real_guards(self):
        for name in self.files:
            with self.subTest(guard=name):self.execute(name,self.expected)

    def test_missing_current_or_extra_members_cannot_be_current_product(self):
        for name in self.files:
            for values in(self.expected-{'scripts/lib/aegis_initrd_classic.py'},self.expected-SETTLE,
                          self.expected-SOCKS,self.expected|{'unapproved.py'}):
                with self.subTest(guard=name,count=len(values)),self.assertRaises((RuntimeError,AssertionError)):
                    self.execute(name,values)

    def test_each_registered_addition_is_required_by_all_real_guards(self):
        for name in self.files:
            for missing in sorted(self.added):
                with self.subTest(guard=name,missing=missing),self.assertRaises((RuntimeError,AssertionError)):
                    self.execute(name,self.expected-{missing})

    def test_each_terminal_asset_is_mandatory_and_old96_is_historical_only(self):
        terminal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))['TERMINAL_ADDED']
        self.assertEqual(len(terminal),9)
        purge={'scripts/lib/aegis-ubuntu-manual-purge.sh'}
        self.assertTrue(purge<=self.expected)
        self.assertEqual(len(self.predecessor-terminal-self.boot-purge-SETTLE-SOCKS),96)
        for name in self.files:
            for missing in terminal:
                with self.subTest(guard=name,missing=missing),self.assertRaises((RuntimeError,AssertionError)):
                    self.execute(name,self.expected-{missing})

    def test_current_selection_hashes_every_file_and_retains_original96_names(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        terminal=renewal['TERMINAL_ADDED']
        selection=json.loads((ROOT/'scripts/security/installer-auto-native-selection-r10.json').read_text())
        pins=selection['source_pins']
        self.assertEqual(set(pins),self.expected)
        self.assertEqual(len(pins),272)
        purge={'scripts/lib/aegis-ubuntu-manual-purge.sh'}
        self.assertTrue(purge<=set(pins))
        self.assertEqual(len(set(pins)-self.added-terminal-self.boot-purge-SETTLE-SOCKS),96)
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
        purge={'scripts/lib/aegis-ubuntu-manual-purge.sh'}
        self.assertEqual(len(terminal),9)
        before_socks=self.predecessor-SOCKS
        before_settle=before_socks-SETTLE
        predecessor=before_settle-purge
        legacy=predecessor-self.boot
        previous=legacy-terminal-{'scripts/lib/aegis_initrd_classic.py'}
        self.assertEqual(len(predecessor-terminal-self.boot),96)
        self.assertEqual(len(before_settle-terminal-self.boot),97)
        self.assertIn(previous,variants)
        self.assertIn(legacy-terminal,variants)
        self.assertIn(legacy,variants)
        self.assertIn(predecessor,variants)
        self.assertIn(before_settle,variants)
        self.assertIn(before_socks,variants)
        self.assertNotIn(self.expected,variants)
        recent=(self.predecessor,self.expected-self.linux_fs-self.snapshot-self.libc,
                self.expected-self.linux_fs-self.snapshot,self.expected-self.linux_fs)
        self.assertEqual([len(roster) for roster in variants],
                         [86,92,91,93,95,96,105,145,147,231,232,233,234,261,265,270])
        for roster in recent:
            self.assertIn(roster,variants)
            self.assertNotIn((roster-{'install.sh'})|{'foreign.py'},variants)
        self.assertNotIn((previous-{'install.sh'})|{'foreign.py'},variants)
        dracut_added={'aegis-boot-policy/src/profile.rs',
                      'aegis-boot-policy/src/runtime/tests/dracut_tests.rs'}
        debian_added={'aegis-boot-policy/src/runtime/tests/debian_tests.rs'}
        prior_boot={name for name in self.boot-self.added if '/debian13' not in name
                    and not name.endswith('/aegis-debian13.rs')}-dracut_added-debian_added
        self.assertEqual(len(prior_boot),40)
        prior145=legacy|prior_boot
        self.assertEqual(len(prior145),145)
        self.assertIn(prior145,variants)
        self.assertNotIn((prior145-{'install.sh'})|{'foreign.py'},variants)
        prior147=prior145|dracut_added
        self.assertEqual(len(prior147),147)
        self.assertIn(prior147,variants)
        self.assertNotIn((prior147-{'install.sh'})|{'foreign.py'},variants)
        for roster in variants:
            self.assertTrue(roster<=self.expected)
            if roster not in recent:
                self.assertTrue(roster.isdisjoint(SOCKS))
            if roster not in (before_socks,*recent):
                self.assertTrue(roster.isdisjoint(SETTLE))
            if roster not in (before_socks,before_settle,predecessor,legacy,legacy-terminal,prior145,prior147,*recent):
                self.assertNotIn('scripts/lib/aegis_initrd_classic.py',roster)

    def test_every_r44_recipe_and_its_control_is_mandatory_custody(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        required=renewal['R44_FROZEN_RECIPES']
        self.assertEqual(len(required),12)
        for name in(QA+'validate-cohort-r10.py',QA+'prevm-kit-gate-r10.py'):
            self.assertEqual(required,runpy.run_path(str(ROOT/name))['R44_FROZEN_RECIPES'])
        # Explicit inert coverage canary, never a hash/body approval.
        canary={name:'0'*64 for name in required}
        renewal['require_r44_recipe_roster'](canary,canary)
        for missing in required:
            partial={k:v for k,v in canary.items()if k!=missing}
            for frozen,reviewed in((partial,canary),(canary,partial)):
                with self.subTest(missing=missing),self.assertRaises(RuntimeError):
                    renewal['require_r44_recipe_roster'](frozen,reviewed)


    def test_outer_pipeline_gate_and_both_controls_require_independent_custody(self):
        renewal=runpy.run_path(str(ROOT/(QA+'renew-pins-r10.py')))
        required=renewal['BATCH_FROZEN_RECIPES']
        self.assertEqual(required,{QA+name for name in (
            'run-local-batch-observer.py','test-local-batch-observer.py',
            'prevm-kit-gate-r10.py','test-prevm-kit-gate-r10.py',
            'test-cloud-init-marker-profile-r21.py',
            'test-cloud-init-marker-profile-r44.py')})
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
