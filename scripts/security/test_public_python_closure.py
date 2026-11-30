"""Public Python imports are checked statically; never execute candidate tests."""
import unittest
import test_export_public_source_tree as base


class PythonClosure(base.ExportFixture):
    def refuses(self, files):
        self.baseline()
        commit = self.commit(files)
        code, _output = self.run_export(commit)
        self.assertNotEqual(code, 0, 'exporter accepted an unclosed Python test dependency')
        self.assertIn('python-test-dependency-missing', {row['class'] for row in self.read_report()['failures']})
        self.assertFalse(self.out.exists())

    def test_missing_import_is_not_a_successful_export(self):
        self.refuses({'src/test_contract.py': 'import unavailable_fixture_module\n'})

    def test_stdlib_root_does_not_admit_an_invented_child_module(self):
        self.refuses({'src/test_contract.py': 'import json.unavailable_fixture_module\n'})

    def test_missing_import_in_imported_helper_is_not_hidden(self):
        self.refuses({'src/test_contract.py': 'import helper\n',
                      'src/helper.py': 'import unavailable_fixture_module\n'})

    def test_missing_relative_import_refuses(self):
        self.refuses({'src/pkg/__init__.py': '',
                      'src/pkg/test_contract.py': 'from . import unavailable_fixture_module\n'})

    def test_missing_named_relative_module_refuses(self):
        self.refuses({'src/pkg/__init__.py': '',
                      'src/pkg/test_contract.py': 'from .absent import value\n'})

    def test_missing_import_in_package_initializer_refuses(self):
        self.refuses({'src/test_contract.py': 'import pkg.helper\n',
                      'src/pkg/__init__.py': 'import unavailable_fixture_module\n',
                      'src/pkg/helper.py': 'value = 1\n'})

    def test_initializer_relative_child_is_traversed(self):
        self.refuses({'src/test_contract.py': 'import pkg\n',
                      'src/pkg/__init__.py': 'from . import helper\n',
                      'src/pkg/helper.py': 'import unavailable_fixture_module\n'})

    def test_initializer_cannot_supply_its_own_missing_import(self):
        self.refuses({'src/test_contract.py': 'import pkg\n',
                      'src/pkg/__init__.py': 'from pkg import unavailable_fixture_module\n'})

    def test_present_relative_modules_and_attributes_pass(self):
        self.baseline()
        commit = self.commit({'src/pkg/__init__.py': 'value = 1\n',
                              'src/pkg/helper.py': 'from . import value\n',
                              'src/pkg/test_contract.py': 'from . import helper\nfrom .helper import value\n'})
        code, _output = self.run_export(commit)
        self.assertEqual(code, 0)

    def test_namespace_package_and_import_cycle_pass(self):
        self.baseline()
        commit = self.commit({'src/test_contract.py': 'import pkg.helper\n',
                              'src/pkg/helper.py': 'from . import other\n',
                              'src/pkg/other.py': 'from . import helper\n'})
        code, _output = self.run_export(commit)
        self.assertEqual(code, 0)

    def test_function_local_name_does_not_supply_a_package_export(self):
        self.refuses({'src/pkg/__init__.py': 'def f():\n    unavailable_fixture_module = 1\n',
                      'src/pkg/test_contract.py': 'from . import unavailable_fixture_module\n'})

    def test_unique_present_module_is_not_excluded_for_search_path_policy(self):
        self.baseline()
        commit = self.commit({'src/test_contract.py': 'import helper\n',
                              'src/harness/helper.py': 'import hashlib\n'})
        code, _output = self.run_export(commit)
        self.assertEqual(code, 0)

    def test_ambiguous_nonstandard_roots_refuse(self):
        self.refuses({'src/test_contract.py': 'import helper\n',
                      'src/first/helper.py': '', 'src/second/helper.py': ''})

    def test_stdlib_and_present_helpers_are_a_positive_control(self):
        self.baseline()
        commit = self.commit({'src/test_contract.py': 'import unittest\nimport helper\n',
                              'src/helper.py': 'import hashlib\n'})
        code, _output = self.run_export(commit)
        self.assertEqual(code, 0)
