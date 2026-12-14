#!/usr/bin/env python3
"""The additive classic verifier must be bound by every native source consumer.

These source-roster controls do not renew a pin, change a frozen recipe, admit
an earlier VM or claim a native test result.
"""
import ast
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[3]


def assignments(name):
    tree=ast.parse((ROOT/name).read_text())
    return {target.id:ast.literal_eval(node.value)
        for node in ast.walk(tree) if isinstance(node,ast.Assign)
        for target in node.targets if isinstance(target,ast.Name) and
        target.id in ('EXTRAS','extras','MODULES')}


class ClassicSourceClosure(unittest.TestCase):
    def test_controller_renewer_and_validator_bind_the_exact_same_product_extras(self):
        controller=assignments('scripts/security/run-installer-auto-native-ci-r10.py')
        expected=set(controller['EXTRAS'])
        self.assertEqual(len(expected),len(controller['EXTRAS']))
        libc_editions={
            'aegis-boot-policy/src/debian13/data/libc_editions.json',
            'aegis-boot-policy/src/debian13/libc_editions.rs',
            'aegis-boot-policy/src/debian13/tests/libc_edition_tests.rs',
            'aegis-boot-policy/src/dracut_editions.json',
        }
        snapshot_editions={
            'aegis-boot-policy/src/debian13/data/editions/files.jsonl',
            'aegis-boot-policy/src/debian13/data/editions/header.json',
            'aegis-boot-policy/src/debian13/data/editions/modules.jsonl',
            'aegis-boot-policy/src/debian13/editions.rs',
            'aegis-boot-policy/src/debian13/tests/edition_tests.rs',
        }
        self.assertEqual(len(libc_editions),4)
        linux_fs={'aegis-boot-policy/src/linux_fs.rs','aegis-boot-policy/src/linux_fs/tests.rs'}
        self.assertEqual(len(snapshot_editions),5)
        self.assertTrue(libc_editions<=expected and snapshot_editions<=expected and linux_fs<=expected)
        self.assertEqual(len(controller['MODULES'])+len(expected-libc_editions-snapshot_editions-linux_fs),261)
        self.assertEqual(len(controller['MODULES'])+len(expected-snapshot_editions-linux_fs),265)
        self.assertEqual(len(controller['MODULES'])+len(expected-linux_fs),270)
        self.assertEqual(len(controller['MODULES'])+len(expected),272)
        terminal={
            'scripts/lib/aegis_auto_boot_transition.py',
            'scripts/lib/aegis_auto_terminal_boot_store.py',
            'scripts/lib/aegis_auto_terminal_register.py',
            'scripts/lib/aegis_auto_terminal_witness.py',
            'packaging/systemd/aegis-auto-terminal-a@.service',
            'packaging/systemd/aegis-auto-terminal-b@.service',
            'packaging/systemd/aegis-auto-terminal-observer.service',
            'packaging/systemd/aegis-auto-terminal-transition.service',
            'packaging/systemd/system-shutdown/aegis-auto-terminal-hook',
        }
        self.assertEqual(len(terminal),9)
        self.assertTrue(terminal<=expected)
        self.assertEqual(len(controller['MODULES'])+len(expected-terminal-{name for name in expected if name.startswith('aegis-boot-policy/')}),108)
        self.assertTrue({'scripts/lib/aegis_initrd_policy.py','scripts/lib/aegis_initrd_classic.py',
            'scripts/lib/aegis_auto_foreign_policy.py','scripts/lib/aegis_auto_ufw_pins.json',
            'scripts/lib/aegis_initrd_classic_editions.json','scripts/tests/test_initrd_classic_editions.py',
            'aegis-boot-policy/src/classic_editions.rs'}<=expected)
        for name in ('scripts/qa/auto-native/renew-pins-r10.py','scripts/qa/auto-native/validate-cohort-r10.py'):
            values=assignments(name)
            with self.subTest(consumer=name):self.assertEqual(set(values.get('extras',values.get('EXTRAS'))),expected)
        self.assertTrue(all((ROOT/name).is_file()for name in expected))


if __name__=='__main__':unittest.main()
