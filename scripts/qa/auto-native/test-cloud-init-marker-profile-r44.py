#!/usr/bin/env python3
"""Source controls for the exact fresh R44 marker profile."""
import ast
from pathlib import Path
import re
import unittest

HERE=Path(__file__).resolve().parent
VM='aegis-b02-native39-20261101-r44'


class R44MarkerProfile(unittest.TestCase):
    def test_exact_new_vm_identity_preserves_closed_refusals(self):
        tree=ast.parse((HERE/'cloud-init-marker-profile-r44.py').read_text())
        load=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='load_binding')
        patterns=[n.args[0].value for n in ast.walk(load)
                  if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
                  and n.func.attr=='fullmatch' and len(n.args)>0
                  and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str)
                  and 'native39' in n.args[0].value]
        self.assertEqual(patterns,[r'aegis-b02-native39-20261101-r44'])
        self.assertIsNotNone(re.fullmatch(patterns[0],VM))
        for old in ('aegis-b02-native39-20261029-r21',
                    'aegis-b02-native39-20261030-r42',
                    'aegis-b02-native39-20261031-r43',
                    'aegis-b03-linux-client-20261030-r42a'):
            self.assertIsNone(re.fullmatch(patterns[0],old))

    def test_complete_r21_guards_and_exact_third_boot_r44_wiring(self):
        old=(HERE/'cloud-init-marker-profile-r21.py').read_text()
        new=(HERE/'cloud-init-marker-profile-r44.py').read_text()
        self.assertIn("r'aegis-b02-native39-20261101-r44'",new)
        self.assertIn("run-initrd-normal-boot-r44.py",new)
        self.assertIn("initrd-normal-boot-profile-r44.py",new)
        self.assertIn("third_boot_attestation_unavailable_or_refused",new)
        self.assertIn("fresh_vm_single_boot_required",(HERE/'cloud-init-marker-guest-r21.py').read_text())
        self.assertIn("r'aegis-b02-native39-[0-9]{8}-r(?:2[1-9]|3[0-9]|40|41|42)'",old)
        self.assertNotEqual(old,new)


if __name__=='__main__':unittest.main()
