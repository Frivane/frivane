#!/usr/bin/env python3
"""Inert failure probes for VM admission and network captures."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile


def module(name):
    source = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), source)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


virt = module('verify-hosted-virt.py')
network = module('capture-network.py')


def check_virt(label, result, expected):
    try:
        virt.probe(lambda: result)
        actual = True
    except SystemExit:
        actual = False
    assert actual == expected, label
    print(f'PASS VM {label}: accepted={actual}')


check_virt('recognized-success', subprocess.CompletedProcess([], 0, 'microsoft\n', ''), True)
check_virt('timeout-code', subprocess.CompletedProcess([], 124, '', ''), False)
check_virt('error-code', subprocess.CompletedProcess([], 1, '', 'failure'), False)
check_virt('none', subprocess.CompletedProcess([], 0, 'none\n', ''), False)
check_virt('empty-success', subprocess.CompletedProcess([], 0, '', ''), False)

with tempfile.TemporaryDirectory(prefix='aegis-host-probes-') as temporary:
    root = Path(temporary)
    cases = [
        ('valid', subprocess.CompletedProcess([], 0, b'[]\n', b''), True, '0'),
        ('failed-with-valid-bytes', subprocess.CompletedProcess([], 124, b'[]\n', b'timeout'), False, '124'),
        ('io-error', subprocess.CompletedProcess([], 5, b'', b'I/O'), False, '5'),
        ('empty-success', subprocess.CompletedProcess([], 0, b'', b''), False, '0'),
        ('malformed-success', subprocess.CompletedProcess([], 0, b'bad', b''), False, '0'),
    ]
    for label, result, expected, code in cases:
        output = root / f'{label}.json'
        try:
            network.capture('4', 'routes', str(output), lambda _command: result)
            actual = True
        except SystemExit:
            actual = False
        assert actual == expected and (root / f'{label}.json.exit').read_text().strip() == code, label
        print(f'PASS network {label}: accepted={actual}, exit={code}')
    timeout_output = root / 'raised-timeout.json'
    def raised(_command):
        raise subprocess.TimeoutExpired(['ip'], 10, output=b'[]\n')
    try:
        network.capture('6', 'rules', str(timeout_output), raised)
        raise AssertionError('timeout accepted')
    except SystemExit:
        assert (root / 'raised-timeout.json.exit').read_text().strip() == '124'
        print('PASS network raised-timeout: accepted=False, exit=124')
