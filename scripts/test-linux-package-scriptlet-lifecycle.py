#!/usr/bin/env python3
"""Exercise the generated DEB/RPM install scriptlets with inert system tools."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def quoted_assignment(name, body):
    assigned = subprocess.run(
        ['/bin/bash', '-c', f"{name}='{body}'\nprintf '%s' \"${name}\""],
        capture_output=True, text=True, check=True, timeout=5,
    ).stdout
    if assigned != body:
        raise AssertionError(f'RPM {name} assignment differs from extracted script')


def extract_scriptlets():
    deb = (ROOT / 'scripts/build-deb-package.sh').read_text()
    match = re.search(r'cat > "\$\{DEBIAN_DIR\}/postinst" <<\'EOF\'\n(.*?)\nEOF', deb, re.S)
    if match is None:
        raise AssertionError('DEB postinst source unavailable')
    scripts = {'deb': match.group(1)}
    rpm = (ROOT / 'scripts/build-rpm-packages.sh').read_text()
    match = re.search(r"^SERVER_POST='(.*?)'\n", rpm, re.M | re.S)
    if match is None:
        raise AssertionError('RPM SERVER_POST source unavailable')
    quoted_assignment('SERVER_POST', match.group(1))
    scripts['SERVER_POST'] = '#!/bin/sh\n' + match.group(1)
    carrier = (ROOT / 'packaging/rpm/client-carrier-scriptlet.sh').read_text()
    if "'" in carrier:
        raise AssertionError('carrier scriptlet contains a single quote')
    for name in ('CLIENT_PRE', 'CLIENT_POST', 'CLIENT_PREUN', 'CLIENT_POSTUN'):
        found = re.search(rf'^{name}="\$\{{CARRIER_FN\}}"\'\n(.*?)\n\'\n', rpm, re.S | re.M)
        if found is None:
            raise AssertionError(f'RPM {name} source unavailable')
        quoted_assignment(name, found.group(1))
        scripts[name] = '#!/bin/sh\n' + carrier + found.group(1) + '\n'
    return scripts


def write_stub(directory, name, body):
    path = directory / name
    path.write_text('#!/bin/sh\n' + body)
    path.chmod(0o755)


def run(script, arguments, env, expected):
    result = subprocess.run(
        ['/bin/sh', str(script), *arguments],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=5,
    )
    if (result.returncode == 0) != expected:
        raise AssertionError(f'{script.name} {arguments}: exit {result.returncode}; stderr={result.stderr!r}')


def main():
    scripts = extract_scriptlets()
    with tempfile.TemporaryDirectory(prefix='aegis-scriptlets-') as scratch:
        work = Path(scratch)
        runtime = work / 'runtime-systemd'
        runtime.mkdir()
        proc_root = work / 'proc-init-root'
        proc_root.touch()
        bins = work / 'bin'
        bins.mkdir()
        state = work / 'enabled-state'
        calls = work / 'systemctl-calls'
        write_stub(bins, 'systemd-sysusers', '[ "${AEGIS_FAIL:-}" != sysusers ]\n')
        write_stub(bins, 'systemd-tmpfiles', '[ "${AEGIS_FAIL:-}" != tmpfiles ]\n')
        write_stub(bins, 'stat', '''if [ "${AEGIS_FOREIGN_ROOT:-0}" = 0 ] || [ "${3:-}" = / ]; then
  printf '1:2\\n'
else
  printf '3:4\\n'
fi
''')
        write_stub(bins, 'systemctl', '''printf '%s\\n' "$*" >> "$AEGIS_CALLS"
[ "${AEGIS_FAIL:-}" = systemctl ] && exit 1
[ "$1" = preset ] && printf 'enabled\\n' > "$AEGIS_STATE"
exit 0
''')
        helper = bins / 'alma-carrier'
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$AEGIS_CARRIER_LOG"\nexit "${AEGIS_CARRIER_STATUS:-0}"\n')
        helper.chmod(0o755)
        carrier_log = work / 'carrier-log'
        env = os.environ.copy()
        env.update({
            'PATH': f'{bins}:/usr/bin:/bin',
            'AEGIS_STATE': str(state),
            'AEGIS_CALLS': str(calls),
            'AEGIS_CARRIER_LOG': str(carrier_log),
        })
        post = scripts['CLIENT_POST']
        preun = scripts['CLIENT_PREUN']
        if post.find('aegis_alma_carrier post') > post.find('systemctl preset'):
            raise AssertionError('client carrier runs after preset')
        if post.find('aegis_alma_policy install') > post.find('systemctl preset'):
            raise AssertionError('client policy runs after preset')
        if post.find('aegis_alma_carrier post') > post.find('aegis_alma_policy install'):
            raise AssertionError('client policy runs before the generation is sealed')
        if preun.find('aegis_alma_carrier preun') > preun.find('disable --now'):
            raise AssertionError('client carrier runs after disable')
        if preun.find('aegis_alma_policy remove') < preun.find('disable --now'):
            raise AssertionError('client policy remove runs before disable')
        for name in ('deb', 'SERVER_POST', 'CLIENT_POST'):
            source = scripts[name]
            if '/run/systemd/system' not in source or '/proc/1/root' not in source:
                raise AssertionError(f'{name}: expected live-root source checks missing')
            # Substitute only the test copy; original builder source stays exact.
            source = source.replace('/run/systemd/system', str(runtime))
            source = source.replace('/proc/1/root', str(proc_root))
            if name == 'CLIENT_POST':
                source = source.replace('/usr/lib/aegis/alma-carrier', str(helper))
            path = work / f'{name}.sh'
            path.write_text(source + '\n')
            subprocess.run(['/bin/sh', '-n', str(path)], check=True, timeout=5)
            initial = ['configure'] if name == 'deb' else ['1']
            upgrade = ['configure', '0.1.0'] if name == 'deb' else ['2']
            state.write_text('absent\n')
            calls.write_text('')
            carrier_log.write_text('')
            run(path, initial, env, True)
            if state.read_text() != 'enabled\n' or 'preset' not in calls.read_text():
                raise AssertionError(f'{name}: first install did not preset')
            if name == 'CLIENT_POST':
                logged = carrier_log.read_text().splitlines()
                if logged[:8] != ['txn', '--step', 'post', '--count', '1', '--name', 'aegis-client', '--epoch']:
                    raise AssertionError(f'client carrier argv: {logged}')
                if '--prior-deny' not in logged or logged[logged.index('--prior-deny') + 1] != 'none':
                    raise AssertionError(f'client carrier deny argv: {logged}')
                if 'policy' not in logged or logged.index('policy') < 8:
                    raise AssertionError(f'client policy argv: {logged}')
            state.write_text('disabled\n')  # independent admin choice
            calls.write_text('')
            run(path, upgrade, env, True)
            if state.read_text() != 'disabled\n' or 'daemon-reload' not in calls.read_text() or 'preset' in calls.read_text():
                raise AssertionError(f'{name}: upgrade changed admin enablement')
            failures = ('tmpfiles', 'systemctl') if name == 'CLIENT_POST' else ('sysusers', 'tmpfiles', 'systemctl')
            for failure in failures:
                run(path, initial, env | {'AEGIS_FAIL': failure}, False)
            calls.write_text('')
            run(path, initial, env | {'AEGIS_FOREIGN_ROOT': '1', 'AEGIS_FAIL': 'systemctl'}, True)
            if calls.read_text():
                raise AssertionError(f'{name}: foreign root contacted systemctl')
            print(f'PASS: {name} initial/upgrade/failures/foreign-root')
        client = work / 'CLIENT_POST.sh'
        state.write_text('absent\n')
        calls.write_text('')
        run(client, ['1'], env | {'AEGIS_CARRIER_STATUS': '78'}, False)
        if state.read_text() != 'absent\n' or calls.read_text():
            raise AssertionError('carrier refusal still reached preset')
        calls.write_text('')
        run(client, ['1'], env | {'AEGIS_CARRIER_STATUS': '69'}, True)
        if state.read_text() != 'enabled\n' or 'preset' not in calls.read_text():
            raise AssertionError('non-Alma carrier status did not keep the old preset')

        def without_helper(name, arch='x86_64'):
            text = scripts[name].replace('/usr/lib/aegis/alma-carrier', str(work / 'missing-carrier'))
            text = text.replace('%{_arch}', arch)
            path = work / f'{name}-missing-{arch}.sh'
            path.write_text(text)
            subprocess.run(['/bin/sh', '-n', str(path)], check=True, timeout=5)
            return path

        run(without_helper('CLIENT_PRE'), ['1'], env, True)
        run(without_helper('CLIENT_PRE'), ['2'], env, False)
        run(without_helper('CLIENT_POST'), ['1'], env, False)
        run(without_helper('CLIENT_POSTUN'), ['0'], env, True)
        # With another instance left, neither step has anything to record.
        run(without_helper('CLIENT_POSTUN'), ['1'], env, True)
        run(without_helper('CLIENT_PREUN'), ['1'], env, True)
        run(without_helper('CLIENT_PREUN'), ['0'], env, False)
        for name, args in (
            ('CLIENT_PRE', ['1']), ('CLIENT_PRE', ['2']), ('CLIENT_POST', ['1']),
            ('CLIENT_POSTUN', ['0']), ('CLIENT_POSTUN', ['1']),
        ):
            run(without_helper(name, 'aarch64'), args, env, True)
        preun = subprocess.run(
            ['/bin/sh', str(without_helper('CLIENT_PREUN', 'aarch64')), '0'],
            env=env, capture_output=True, text=True, check=False, timeout=5)
        if ('aegis_alma_carrier_missing' in preun.stderr
                or 'aegis_alma_policy_missing' in preun.stderr):
            raise AssertionError(preun.stderr)
        link = work / 'carrier-link'
        link.symlink_to(helper)
        linked = scripts['CLIENT_POST'].replace('/usr/lib/aegis/alma-carrier', str(link))
        linked = linked.replace('%{_arch}', 'x86_64')
        linked_path = work / 'CLIENT_POST-link.sh'
        linked_path.write_text(linked)
        calls.write_text('')
        run(linked_path, ['1'], env, False)
        if calls.read_text():
            raise AssertionError('symlink helper was executed')
        print('PASS: client carrier refusal, foreign OS, missing helper, symlink')


if __name__ == '__main__':
    main()
