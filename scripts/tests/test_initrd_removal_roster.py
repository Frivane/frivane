"""Сверка нативного перечня с владельцами AUTO; поведение проверяет Rust."""
import ast
from pathlib import Path
import re
import unittest
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]


def native_roster(filename, name):
    source = (ROOT / 'aegis-boot-policy/src' / filename).read_text()
    match = re.search(r'\bconst ' + re.escape(name) + r':[^=]+ = &\[(.*?)\];', source, re.DOTALL)
    if match is None:
        raise ValueError('unknown native roster declaration: ' + name)
    return ast.literal_eval('[' + match.group(1) + ']')


p = SimpleNamespace(
    _REMOVAL_AUTO_PATHS=native_roster('state.rs', 'AUTO_PATHS'),
    _REMOVAL_AUTO_GLOBS=native_roster('state.rs', 'AUTO_GLOBS'),
    _REMOVAL_AUTO_UNITS=native_roster('actors.rs', 'AUTO_UNITS'),
    _REMOVAL_DYNAMIC_UNITS=native_roster('actors.rs', 'PREFIXES'),
)


def tree(name):
    return ast.parse((ROOT / 'scripts/lib' / name).read_text())


def strings(node):
    return {item.value for item in ast.walk(node)
            if isinstance(item, ast.Constant) and isinstance(item.value, str)}


def assignment(module, name):
    return next(node.value for node in module.body if isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == name
                        for target in node.targets))


def function(module, name):
    return next(node for node in module.body if isinstance(node, ast.FunctionDef)
                and node.name == name)


def guardian_paths(module):
    """Resolve only literal Path construction and parent/name joins, without import."""
    values = {}
    def path_value(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'Path':
            return Path(path_value(node.args[0]))
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.Attribute) and node.attr == 'parent':
            return path_value(node.value).parent
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return path_value(node.left) / path_value(node.right)
        raise ValueError('not a literal path expression')
    for node in module.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = path_value(node.value)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
    selected = {'INSTALL', 'POLICY'}
    selected |= {name for name in values if name.startswith('ROTATION_')
                 and isinstance(values[name], Path)}
    watched = {values[name] for name in selected}
    pending_check = function(module, '_boot_pending_absent')
    loops = [node for node in ast.walk(pending_check) if isinstance(node, ast.For)]
    if not loops or any(not isinstance(loop.iter, ast.Tuple) for loop in loops):
        raise ValueError('unknown authoritative pending roster expression')
    for loop in loops:
        for node in loop.iter.elts:
            value = path_value(node)
            if not isinstance(value, Path):
                raise ValueError('authoritative pending check is not a Path')
            watched.add(value)
    return {str(path) for path in watched}


class RosterSources(unittest.TestCase):
    def test_paths_equal_installer_classifier_guardian_and_terminal_authorities(self):
        installer = tree('aegis_installer_auto_v2.py')
        owners = set(ast.literal_eval(assignment(installer, 'UNINSTALL_OWNERS')))
        classifier = (ROOT / 'scripts/aegis-ubuntu-uninstall.sh').read_text().split(
            'explicit_device_role() {', 1)[1].split('\n}', 1)[0]
        paths = set(re.findall(r'^        (/\S+) \\?$', classifier, re.MULTILINE))
        # The classifier also names the typed uninstall journal: while it is
        # open, only that journal may finish the removal.
        self.assertIn('        /var/lib/aegis-auto-uninstall; do', classifier)
        paths.add('/var/lib/aegis-auto-uninstall')
        paths |= {value for value in strings(installer)
                  if value.startswith('/var/lib/aegis-install/client/auto-')
                  and value.endswith(('.json', '.conf'))}
        paths |= guardian_paths(tree('aegis_auto_guardian.py'))
        paths |= {name for name in owners if not name.startswith('/etc/systemd/system/')
                  or name.endswith('aegis-auto-terminal-transition.conf')}
        paths.discard('/var/lib/aegis-install/client/device-guard.conf')
        passive = strings(function(installer, '_passive_removal_no_owner'))
        paths |= {name for name in passive if name == '/var/lib/aegis-install/auto-client'}
        self.assertEqual(set(p._REMOVAL_AUTO_PATHS), paths)
        self.assertEqual(len(p._REMOVAL_AUTO_PATHS), len(paths))

    def test_units_and_instance_prefixes_equal_uninstall_authority(self):
        installer = tree('aegis_installer_auto_v2.py')
        actors = set(ast.literal_eval(assignment(installer, '_UNINSTALL_ACTOR_UNITS')))
        shared = {'aegis-client.service', 'aegis-device-egress-guard.service',
                  'aegis-foreign-policy-monitor.service', 'aegis-auto-clean-shutdown.service',
                  'aegis-device-dhcp-refresh.service', 'aegis-device-dhcp-refresh.timer'}
        self.assertEqual(set(p._REMOVAL_AUTO_UNITS), actors - shared)
        jobs = strings(function(installer, '_uninstall_no_queued_actor_jobs'))
        queued = {value for value in jobs if value.startswith('aegis-') and value.endswith(('.service', '.timer'))}
        # The AUTO uninstall also waits for the role's own units; an explicit
        # role keeps them running under the locks that removal holds.
        self.assertEqual(queued, shared)
        prefixes = {value for value in jobs if value.startswith('aegis-') and value.endswith('@')}
        self.assertEqual(set(p._REMOVAL_DYNAMIC_UNITS), prefixes)
        instances = strings(function(installer, '_uninstall_terminal_instances_stopped'))
        self.assertTrue({name.removesuffix('*.service') for name in instances
                         if name.endswith('@*.service')} <= prefixes)

    def test_registrar_transition_owners_and_pending_glob_remain_observed(self):
        registrar = tree('aegis_auto_terminal_register.py')
        installer = tree('aegis_installer_auto_v2.py')
        configured = strings(function(registrar, 'configure_site'))
        self.assertIn('31-aegis-auto-terminal-transition.conf', configured)
        for name in configured:
            if name.startswith('/var/lib/aegis-install/client/auto-'):
                self.assertIn(name, p._REMOVAL_AUTO_PATHS)
        pending = {value for value in strings(function(registrar, 'prepare'))
                   if value.startswith('auto-') and 'pending' in value
                   and value.endswith('-') and '(' not in value}
        classifier = (ROOT / 'scripts/aegis-ubuntu-uninstall.sh').read_text().split(
            'explicit_device_role() {', 1)[1].split('\n}', 1)[0]
        patterns = set(re.findall(r"'/var/lib/aegis-install/client/([^']*[*?][^']*)'", classifier))
        self.assertEqual(set(p._REMOVAL_AUTO_GLOBS), patterns | {name + '*.json' for name in pending})
        authority = strings(function(installer, '_passive_removal_no_owner'))
        self.assertTrue({value for value in authority if value.endswith(
            '/31-aegis-auto-terminal-transition.conf')} <= set(p._REMOVAL_AUTO_PATHS))


    def test_new_authoritative_pending_name_changes_the_derived_roster(self):
        extra = '/var/lib/aegis-install/client/auto-example-pending.json'
        for expression in ('NEXT_PENDING', 'Path(' + repr(extra) + ')'):
            with self.subTest(expression=expression):
                module = tree('aegis_auto_guardian.py')
                module.body.insert(0, ast.parse('NEXT_PENDING = Path(' + repr(extra) + ')').body[0])
                pending = function(module, '_boot_pending_absent')
                loop = next(node for node in ast.walk(pending) if isinstance(node, ast.For))
                loop.iter.elts.append(ast.parse(expression, mode='eval').body)
                derived = guardian_paths(module)
                self.assertIn(extra, derived)
                self.assertFalse(derived <= set(p._REMOVAL_AUTO_PATHS))


if __name__ == '__main__':
    unittest.main()
