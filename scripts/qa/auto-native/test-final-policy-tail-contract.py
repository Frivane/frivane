"""Local actual-wire replay of the controller's real final-policy AST block.

External inventory/CLI/PID1 reads are replaced with immutable captured native78
readbacks. This is a caller regression, never Store or native acceptance.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=Path, required=True)
parser.add_argument('--capture', type=Path, required=True)
parser.add_argument('--expect', choices=('prepatch', 'pass'), required=True)
args = parser.parse_args()
source = args.source
capture = args.capture
manifest = json.loads((capture / 'manifest.json').read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
for stage in manifest['stages']:
    assert sha((capture / stage['projection_file']).read_bytes()) == stage['sha256']
assert sha((capture / 'projection-current.json').read_bytes()) == manifest['current_sha256']
assert len(manifest['stages']) == 7
module = runpy.run_path(str(source))
boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

def projection(path):
    value = json.loads(path.read_bytes())
    # The guest boot is not the isolated local container boot. Only this fixed
    # native readback field is adapted; all other wire fields remain captured.
    value['terminal']['boot_id'] = boot_id
    return value

historical = [projection(capture / item['projection_file']) for item in manifest['stages']]
current = projection(capture / 'projection-current.json')
pid1 = json.loads((capture / 'pid1-current.json').read_bytes())
chain = []
admitted = {35: [], 36: [], 38: []}
for item, wire in zip(manifest['stages'], historical, strict=True):
    index = item['index']
    mode = wire['stage']['mode']
    path = Path(item['path'])
    original, final = module['native_stage_inspection_shape'](wire, path, mode, index)
    admitted[index].append((str(path), wire, original, final))
first = next(item for item in admitted[35] if item[1]['stage']['mode'] == 'socks-only')
prior_roles = first[2]
for index in (35, 36, 38):
    ordered, prior_roles = module['native_order_inspections'](
        admitted[index], prior_roles, index)
    for ordinal, (path, wire, _, _) in enumerate(ordered):
        chain.append({'index': index, 'ordinal': ordinal, 'path': path,
                      'mode': wire['stage']['mode'],
                      'inspection_sha256': module['native_immutable_inspection_sha'](wire)})
assert current['stage']['path'] == chain[-1]['path']
assert current['published_paths']['current_verified'] is True
stage_roots = {str(Path(item['path']).parent.parent): [1, ordinal + 2]
               for ordinal, item in enumerate(manifest['stages'])}
assert len(stage_roots) == 7

source_tree = ast.parse(source.read_text())
main = next(node for node in source_tree.body if isinstance(node, ast.FunctionDef)
            and node.name == 'main')
final_block = next(node for node in ast.walk(main) if isinstance(node, ast.If)
    and "result['status'] == 'pass_filesystem_only' and passed == 39" in ast.unparse(node.test)
    and any(isinstance(child, ast.Constant) and child.value ==
            'native_stage_final_inventory_changed' for child in ast.walk(node)))
compiled = compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(final_block)],
    type_ignores=[])), str(source), 'exec')
import subprocess
from unittest.mock import patch

base = next(node for node in current['final_roles'] if node['role'] == 'base-unit')
environment = next(node for node in current['final_roles'] if node['role'] == 'environment')
record = {'head': manifest['head'], 'binary_sha256': manifest['binary_sha256'],
          'client_binary_sha256': 'a' * 64, 'server_binary_sha256': 'b' * 64}
checks = []

def run_case(label, expected_error=None):
    with tempfile.TemporaryDirectory(prefix='aegis-final-tail-local-') as temporary:
        directory = Path(temporary)
        (directory / 'native-stage-seed.json').write_bytes(b'local-seed\n')
        (directory / 'native-stage-postarm-seed.json').write_bytes(b'local-postarm\n')
        case_chain = copy.deepcopy(chain)
        case_wire = copy.deepcopy(current)
        case_roles = copy.deepcopy(prior_roles)
        case_pid1 = copy.deepcopy(pid1)
        account = {'environment_sha256': environment['sha256']}
        if label == 'wrong_path':
            case_chain[-1]['path'] = '/var/lib/foreign/admin/.auto-' + '0' * 32
        elif label == 'wrong_type':
            case_chain[-1]['path'] = None
        elif label == 'physical_role_swap':
            index = next(i for i, role in enumerate(case_roles) if role[0] == 'base-unit')
            altered = list(case_roles[index]); altered[-1] += 1
            case_roles[index] = tuple(altered); case_roles.sort()
        elif label == 'pid1_changed':
            case_pid1['NeedDaemonReload'] = 'yes'
        elif label == 'environment_changed':
            account['environment_sha256'] = '0' * 64
        elif label == 'current_role_changed':
            node = next(node for node in case_wire['current_fixed']
                        if node['role'] == 'base-unit')
            node['inode'] += 1
        result = {'status': 'pass_filesystem_only', 'qa_relay_lease_continuous': True,
                  'relay_pid1_stopped': True, 'capture_topology_pid1_stopped': True,
                  'selector_outcomes': [{'index': index, 'name': f'local-{index}',
                                         'status': 'passed'} for index in range(39)],
                  'qa_relay_receipt_sha256': 'c' * 64}
        observed = []
        def inspected(binary, path, current=False, **kwargs):
            assert binary == Path('/installed/client') and current is True
            observed.append('installed_cli_current')
            return case_wire
        def inventory():
            observed.append('inventory')
            return stage_roots
        def pid1_readback(roles):
            observed.append('pid1_readback')
            stdout = ''.join(f'{key}={value}\n' for key, value in case_pid1.items()).encode()
            response = subprocess.CompletedProcess([], 0, stdout, b'')
            original = module['native_final_pid1']
            with patch.object(original.__globals__['subprocess'], 'run',
                              return_value=response) as shown:
                value = original(roles)
                assert shown.call_args.args[0][:3] == [
                    '/usr/bin/systemctl', 'show', 'aegis-client.service']
            return value
        env = dict(module)
        env.update({'result': result, 'passed': 39,
            'cutoff': time.monotonic() + 60,
            'stage_chain': case_chain, 'known_stages': stage_roots,
            'initial_stages': {}, 'native_stage_inventory': inventory,
            'native_inspector': inspected, 'native_final_pid1': pid1_readback,
            'installed': {'installed_binary': Path('/installed/client'),
                          'native_runtime_account': account},
            'root': directory, 'directory': directory, 'prior_roles': case_roles,
            'record': record, 'source': {'local': 'source-bound'},
            'seed': {'provision_sha256': 'd' * 64}, 'retain_anchor': directory,
            'first_arm': {'local': 'already-bound'}})
        try:
            exec(compiled, env)
        except Exception as error:
            assert expected_error is not None, (label, type(error).__name__, str(error))
            if expected_error == 'AttributeError':
                assert type(error) is AttributeError
                assert str(error) == "'str' object has no attribute 'parent'"
            elif expected_error == 'TypeError':
                assert type(error) is TypeError
            else:
                assert type(error) is RuntimeError and str(error) == expected_error, (
                    label, type(error).__name__, str(error))
            assert not (directory / 'native-stage-final-policy.json').exists()
            checks.append(label + '_refused')
        else:
            assert expected_error is None
            final_path = directory / 'native-stage-final-policy.json'
            final = json.loads(final_path.read_bytes())
            assert final['stages'] == case_chain
            assert final['final_fixed_roles'] == case_wire['final_roles']
            assert final['final_pid1'] == case_pid1
            assert result['native_stage_chain_sha256'] == sha(final_path.read_bytes())
            assert result['native_stage_chain_count'] == 7
            assert result['native_current_fixed_sha256'] == base['sha256']
            assert observed == ['inventory', 'installed_cli_current', 'pid1_readback']
            checks.append(label + '_completed')

expected = args.expect
if expected == 'prepatch':
    run_case('actual_caller', 'AttributeError')
else:
    run_case('actual_caller')
    run_case('wrong_path', 'native_stage_inspection_identity_refused')
    run_case('wrong_type', 'TypeError')
    run_case('physical_role_swap', 'native_stage_final_chain_changed')
    run_case('pid1_changed', 'native_final_pid1_generation_changed')
    run_case('environment_changed', 'native_stage_final_fixed_roles_changed')
    run_case('current_role_changed', 'native_stage_final_current_fixed_changed')
print(json.dumps({'schema':'aegis_auto_native78_final_tail_local_v1',
    'outcome': ('exact_caller_string_path_failure_reproduced'
                if expected == 'prepatch' else 'actual_final_policy_block_completed'),
    'checks':checks,'passed':len(checks),
    'controller_sha256':sha(source.read_bytes()),
    'manifest_sha256':sha((capture / 'manifest.json').read_bytes()),
    'current_wire_sha256':manifest['current_sha256'],
    'historical_count':len(historical),'native_acceptance':False,
    'release_acceptance':False},sort_keys=True))
