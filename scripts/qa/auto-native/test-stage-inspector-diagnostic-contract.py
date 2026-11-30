"""Local negative controls for bounded native inspector diagnostics.

This exercises only the subprocess adapter; it does not mint StageGuard proof.
"""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
namespace = runpy.run_path(str(ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py'))
inspect = namespace['native_inspector']
secret = b'private-output-must-not-appear'
checks = []


def refused(result, expected, phase):
    diagnostic = {}
    with patch.object(inspect.__globals__['subprocess'], 'run', return_value=result):
        try:
            inspect(Path('/installed/client'), Path('/var/lib/retained/stage'),
                    diagnostic=diagnostic)
        except RuntimeError as error:
            assert str(error) == expected
        else:
            raise AssertionError(expected)
    assert diagnostic['phase'] == phase
    assert secret.decode() not in json.dumps(diagnostic)
    return diagnostic


known = (b'AUTO_FINALIZED_STAGE_INSPECT_DIAGNOSTIC phase=sealed_start\n'
         b'AUTO finalized stage inspection refused\n')
diagnostic = refused(subprocess.CompletedProcess([], 1, b'', known),
                     'native_stage_inspector_refused', 'sealed_start')
assert diagnostic == {'status': 'completed', 'current': False,
    'stdout_bytes': 0, 'stdout_sha256': hashlib.sha256(b'').hexdigest(),
    'stderr_bytes': len(known), 'stderr_sha256': hashlib.sha256(known).hexdigest(),
    'exit_code': 1, 'phase': 'sealed_start'}
checks.append('known_closed_phase_and_output_hashes')

mixed = known + secret
diagnostic = refused(subprocess.CompletedProcess([], 1, b'', mixed),
                     'native_stage_inspector_refused', None)
assert diagnostic['stderr_sha256'] == hashlib.sha256(mixed).hexdigest()
checks.append('raw_private_suffix_is_not_projected')

unknown = (b'AUTO_FINALIZED_STAGE_INSPECT_DIAGNOSTIC phase=private\n'
           b'AUTO finalized stage inspection refused\n')
refused(subprocess.CompletedProcess([], 1, b'', unknown),
        'native_stage_inspector_refused', None)
checks.append('unknown_phase_not_projected')

diagnostic = {}
with patch.object(inspect.__globals__['subprocess'], 'run',
                  side_effect=subprocess.TimeoutExpired([], 15, output=secret,
                                                         stderr=secret)):
    try:
        inspect(Path('/installed/client'), Path('/var/lib/retained/stage'),
                diagnostic=diagnostic)
    except RuntimeError as error:
        assert str(error) == 'native_stage_inspector_unavailable'
    else:
        raise AssertionError('timeout admitted')
assert diagnostic['status'] == 'timeout' and diagnostic['phase'] is None
assert diagnostic['stdout_sha256'] == hashlib.sha256(secret).hexdigest()
assert secret.decode() not in json.dumps(diagnostic)
checks.append('timeout_hash_only')

diagnostic = {}
with patch.object(inspect.__globals__['subprocess'], 'run',
                  side_effect=FileNotFoundError(secret.decode())):
    try:
        inspect(Path('/installed/client'), Path('/var/lib/retained/stage'),
                diagnostic=diagnostic)
    except RuntimeError as error:
        assert str(error) == 'native_stage_inspector_unavailable'
    else:
        raise AssertionError('spawn error admitted')
assert diagnostic['status'] == 'spawn_error' and diagnostic['phase'] is None
assert secret.decode() not in json.dumps(diagnostic)
checks.append('spawn_error_is_static')

diagnostic = {}
with patch.object(inspect.__globals__['subprocess'], 'run',
                  return_value=subprocess.CompletedProcess([], 0, b'{}\n', b'')):
    assert inspect(Path('/installed/client'), Path('/var/lib/retained/stage'),
                   diagnostic=diagnostic) == {}
assert diagnostic['status'] == 'completed' and diagnostic['exit_code'] == 0
assert diagnostic['phase'] is None
checks.append('successful_json_path_unchanged')

current_diagnostic = {}
with patch.object(inspect.__globals__['subprocess'], 'run',
                  return_value=subprocess.CompletedProcess([], 1, b'', known)) as run:
    try:
        inspect(Path('/installed/client'), Path('/var/lib/retained/stage'),
                current=True, diagnostic=current_diagnostic)
    except RuntimeError as error:
        assert str(error) == 'native_stage_inspector_refused'
    else:
        raise AssertionError('current refusal admitted')
    assert run.call_args.args[0][-1] == '--current'
assert current_diagnostic['current'] is True
assert current_diagnostic['phase'] == 'sealed_start'
checks.append('current_flag_and_diagnostic_forwarded')

print(json.dumps({'schema': 'aegis_auto_native_inspector_diagnostic_local_v1',
                  'checks': checks, 'passed': len(checks),
                  'native_acceptance': False, 'release_acceptance': False},
                 sort_keys=True))
