"""Upgrade rewrite of the client guard drop-in that predates CAP_NET_RAW."""
import pathlib
import subprocess
import tempfile
import types
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
GUARD = ROOT / 'scripts/aegis-device-egress-guard.sh'
POSTINST = ROOT / 'scripts/build-split-deb-packages.sh'
HELPER = '/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh'
OLD = ('+/usr/bin/setpriv --bounding-set=-all,+net_admin,+sys_admin,+sys_ptrace '
       '--inh-caps=-all --ambient-caps=-all --no-new-privs -- /bin/bash ' + HELPER)
NEW = ('+/usr/bin/setpriv --bounding-set=-all,+net_admin,+net_raw,+sys_admin,+sys_ptrace '
       '--inh-caps=-all --ambient-caps=-all --no-new-privs -- /bin/bash ' + HELPER)


def load():
    text = GUARD.read_text()
    start = text.index("STATE = '/var/lib/aegis-install/client/device-guard.conf'",
                       text.index("<<'PY_DROPIN_REFRESH'"))
    stop = text.index("\ndef read_regular(", start)
    namespace = {}
    exec(text[start:stop], namespace)
    return namespace['refresh_client_dropin_text']


def sample(hook, timeout='60', after='aegis-device-egress-guard.service ufw.service'):
    return (
        "[Unit]\n"
        "Requires=aegis-device-egress-guard.service\n"
        f"After={after}\n"
        "[Service]\n"
        "Type=notify\n"
        "NotifyAccess=main\n"
        f"TimeoutStartSec={timeout}\n"
        "Environment=AEGIS_DEVICE_GUARD_STATE=/var/lib/aegis-install/client/device-guard.conf\n"
        f"ExecStartPre={hook} bind\n"
        f"ExecStartPost={hook} capture-bind-legacy\n"
        f"ExecStopPost={hook} block\n"
    )


class DropinRefresh(unittest.TestCase):
    def setUp(self):
        self.refresh = load()

    def test_old_dropin_gains_cap_net_raw_and_keeps_the_timeout(self):
        updated = self.refresh(sample(OLD, '180'))
        self.assertEqual(updated, sample(NEW, '180'))
        self.assertNotIn('+net_admin,+sys_admin', updated)
        self.assertEqual(updated.count('+net_raw'), 3)

    def test_current_dropin_is_left_alone(self):
        self.assertIsNone(self.refresh(sample(NEW)))

    def test_both_reviewed_timeouts(self):
        for timeout in ('60', '180'):
            with self.subTest(timeout=timeout):
                self.assertEqual(self.refresh(sample(OLD, timeout)), sample(NEW, timeout))
                self.assertIsNone(self.refresh(sample(NEW, timeout)))

    def test_any_extra_directive_is_refused_instead_of_copied(self):
        for extra in ('ExecStartPre=/bin/true\n', 'Environment=AEGIS_EXTRA=1\n'):
            for hook in (OLD, NEW):
                with self.subTest(extra=extra, hook=hook):
                    altered = sample(hook).replace('[Service]\n', '[Service]\n' + extra)
                    with self.assertRaises(ValueError):
                        self.refresh(altered)

    def test_unreviewed_timeout_is_refused(self):
        for timeout in ('59', '61', '179', '181', '600'):
            for hook in (OLD, NEW):
                with self.subTest(timeout=timeout, hook=hook):
                    with self.assertRaises(ValueError):
                        self.refresh(sample(hook, timeout))

    def test_mixed_hook_generations_are_refused(self):
        for old_action in ('bind', 'capture-bind-legacy', 'block'):
            with self.subTest(old_action=old_action):
                mixed = sample(NEW).replace(f'{NEW} {old_action}\n', f'{OLD} {old_action}\n')
                with self.assertRaises(ValueError):
                    self.refresh(mixed)

    def test_header_and_one_byte_hook_changes_are_refused(self):
        for altered in (sample(OLD).replace('Type=notify', 'Type=simple'),
                        sample(OLD).replace('After=aegis-device-egress-guard.service ufw.service',
                                            'After=aegis-device-egress-guard.service'),
                        sample(OLD).replace('After=aegis-device-egress-guard.service ufw.service',
                                            'After=ufw.service aegis-device-egress-guard.service'),
                        sample(OLD).replace('--no-new-privs', '--no-new-priv')):
            with self.subTest(altered=altered.splitlines()[0:8]):
                with self.assertRaises(ValueError):
                    self.refresh(altered)

    def test_foreign_hook_is_refused(self):
        foreign = sample(OLD).replace(' capture-bind-legacy', ' capture-bind')
        with self.assertRaises(ValueError):
            self.refresh(foreign)

    def test_postinst_refreshes_an_armed_dropin_without_resume(self):
        text = POSTINST.read_text()
        self.assertIn('refresh-client-dropin', text)
        self.assertIn('device-guard.conf', text)
        refresh = text.index('refresh-client-dropin')
        # The armed-state exit stays ahead of resume, and the rewrite follows it.
        self.assertLess(text.index("os.path.lexists(prefix + \"/var/lib/aegis-install/client/device-guard.conf\")"),
                        refresh)

    def test_restart_names_the_previous_client_before_it_stops(self):
        text = GUARD.read_text()
        main = text.index('\ndef main():', text.index("<<'PY_DROPIN_REFRESH'"))
        publish = text.index("        publish_restart_handoff()", main)
        reload_monitor = text.index("            restart_monitor()", main)
        restart = text.index("'/usr/bin/systemctl', 'restart', 'aegis-client.service'", main)
        clear = text.index("            clear_restart_handoff()", main)
        self.assertLess(publish, reload_monitor)
        self.assertLess(reload_monitor, restart)
        self.assertLess(restart, clear)
        self.assertIn("aegis_client_restart_handoff_v1", text)
        self.assertIn("previous_starttime", text)

    def test_monitor_restart_arms_its_nonce_and_proves_the_monitor_stays_up(self):
        text = GUARD.read_text()
        start = text.index('\ndef restart_monitor():')
        body = text[start:text.index('\ndef main():', start)]
        self.assertLess(body.index('publish_monitor_restart_nonce()'),
                        body.index("'/usr/bin/systemctl', 'restart', MONITOR_UNIT"))
        self.assertLess(body.index("'/usr/bin/systemctl', 'restart', MONITOR_UNIT"),
                        body.index('monitor_running()'))
        self.assertLess(body.index('monitor_running()'), body.index('block_client()'))
        self.assertIn("'/usr/bin/systemctl', 'is-active', MONITOR_UNIT", text)
        self.assertIn("['/bin/bash', HELPER, 'block']", text)
        self.assertIn("MONITOR_UNIT = 'aegis-foreign-policy-monitor.service'", text)
        self.assertIn("'/var/lib/aegis-install/client/foreign-monitor-restart-nonce.json'", text)


def load_refresh():
    """The refresh-client-dropin heredoc as a module, without running main()."""
    text = GUARD.read_text()
    start = text.index("<<'PY_DROPIN_REFRESH'\n") + len("<<'PY_DROPIN_REFRESH'\n")
    namespace = {'__name__': 'guard_refresh'}
    exec(text[start:text.index('\nPY_DROPIN_REFRESH\n', start)], namespace)
    return namespace


class MonitorRestartStep(unittest.TestCase):
    """Drive main() with a fake PID1: the nonce precedes the monitor restart,
    and a monitor that is not running afterwards blocks and fails the step."""

    def run_main(self, monitor='healthy', restart_seconds=0, restart_error=None,
                 timer_output=b'TimeoutStopUSec=1min 30s\nTimeoutStartUSec=3min\n',
                 expected_budget=280, block_rc=0):
        guard = load_refresh()
        events = []
        clock = [0.0]
        pids = iter(range(4000, 5000))
        state = tempfile.NamedTemporaryFile('w', delete=False)
        state.write('armed=1\n')
        state.close()
        self.addCleanup(pathlib.Path(state.name).unlink)

        def run(argv, **kwargs):
            argv = list(argv)
            if 'TimeoutStopUSec,TimeoutStartUSec' in argv:
                return subprocess.CompletedProcess(argv, 0, timer_output, b'')
            if 'Job,ActiveState,SubState' in argv:
                events.append('pending_job_snapshot')
                return subprocess.CompletedProcess(argv, 0,
                    b'Job=42\nActiveState=activating\nSubState=start-post\n', b'')
            if argv == ['/usr/bin/systemctl', 'restart', 'aegis-foreign-policy-monitor.service']:
                events.append('monitor_restart')
                if monitor == 'restart_fails':
                    raise subprocess.CalledProcessError(1, argv)
                return subprocess.CompletedProcess(argv, 0)
            if argv[:2] == ['/usr/bin/systemctl', 'is-active'] and argv[-1] == 'aegis-foreign-policy-monitor.service':
                events.append('monitor_is_active')
                up = monitor in ('healthy', 'crash_loop')
                return subprocess.CompletedProcess(argv, 0 if up else 3,
                                                   b'active\n' if up else b'inactive\n', b'')
            if argv[:3] == ['/usr/bin/systemctl', 'show', 'aegis-foreign-policy-monitor.service']:
                pid = 4242 if monitor == 'healthy' else next(pids)
                return subprocess.CompletedProcess(argv, 0, b'MainPID=%d\n' % pid, b'')
            if argv == ['/bin/bash', HELPER, 'block']:
                self.assertEqual(kwargs['env']['AEGIS_DEVICE_GUARD_STATE'], guard['STATE'])
                events.append('block')
                return subprocess.CompletedProcess(argv, block_rc)
            if 'aegis-client.service' in argv and 'restart' in argv:
                events.append('client_restart')
                self.assertIn(f'{expected_budget}s', argv)
                self.assertEqual(kwargs['timeout'], expected_budget + 10)
                # Independent persistent deny model: a restart of the client
                # never stops/releases the guard, even after the v1 receipt
                # expires. Do not confuse receipt validity with guard lifetime.
                for moment in (0, 28.5, 89, 90, 93.5, restart_seconds):
                    if moment <= restart_seconds:
                        self.assertEqual(pathlib.Path(state.name).read_text(), 'armed=1\n')
                        self.assertNotIn('clear_handoff', events)
                        self.assertFalse(any(word in events for word in ('release', 'disarm')))
                clock[0] += restart_seconds
                if restart_error:
                    raise restart_error(argv)
                return subprocess.CompletedProcess(argv, 0)
            if argv[:2] == ['/usr/bin/systemctl', 'show']:
                events.append('failure_snapshot')
                return subprocess.CompletedProcess(argv, 0, b'', b'')
            if argv[:2] in (['/usr/bin/systemctl', 'daemon-reload'], ['/usr/bin/systemctl', 'is-active']):
                return subprocess.CompletedProcess(argv, 0)
            raise AssertionError(argv)

        def sleep(seconds):
            clock[0] += seconds

        fake_subprocess = types.SimpleNamespace(
            run=run, DEVNULL=subprocess.DEVNULL, SubprocessError=subprocess.SubprocessError,
            CalledProcessError=subprocess.CalledProcessError, TimeoutExpired=subprocess.TimeoutExpired)
        guard.update(
            STATE=state.name, subprocess=fake_subprocess,
            time=types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep, monotonic_ns=lambda: 0),
            read_regular=lambda path, limit: (b'armed=1\n' if path == state.name else b'old\n'),
            refresh_client_dropin_text=lambda text: 'new\n',
            publish=lambda text: events.append('publish_dropin'),
            publish_restart_handoff=lambda: events.append('handoff'),
            publish_monitor_restart_nonce=lambda: events.append('nonce'),
            clear_monitor_restart_nonce=lambda: events.append('clear_nonce'),
            clear_restart_handoff=lambda: events.append('clear_handoff'))
        real_isdir = guard['os'].path.isdir
        with mock.patch.object(guard['os'].path, 'isdir',
                               side_effect=lambda path: path == '/run/systemd/system' or real_isdir(path)):
            try:
                guard['main']()
                error = None
            except Exception as caught:
                error = caught
        self.assertEqual(pathlib.Path(state.name).read_text(), 'armed=1\n')
        return events, error, clock[0]

    def compact(self, events):
        return [event for index, event in enumerate(events)
                if event != 'monitor_is_active' or events[index - 1] != 'monitor_is_active']

    def test_healthy_restart_arms_the_nonce_first_and_waits_for_a_stable_monitor(self):
        events, error, elapsed = self.run_main('healthy')
        self.assertIsNone(error)
        self.assertEqual(self.compact(events), ['publish_dropin', 'handoff', 'nonce', 'monitor_restart',
                                                'monitor_is_active', 'client_restart',
                                                'clear_nonce', 'clear_handoff'])
        self.assertGreaterEqual(elapsed, 1.0)
        self.assertLessEqual(elapsed, 5.0)

    def test_monitor_not_running_after_restart_blocks_and_fails(self):
        for monitor in ('inactive', 'crash_loop', 'restart_fails'):
            with self.subTest(monitor):
                events, error, elapsed = self.run_main(monitor)
                self.assertIsInstance(error, Exception)
                self.assertIn('block', events)
                self.assertNotIn('client_restart', events)
                self.assertLess(events.index('nonce'), events.index('monitor_restart'))
                self.assertLess(events.index('monitor_restart'), events.index('block'))
                self.assertEqual(events[-2:], ['clear_nonce', 'clear_handoff'])
                self.assertLessEqual(elapsed, 5.5)

    def test_slow_restart_keeps_guard_armed_beyond_the_unchanged_receipt(self):
        events, error, elapsed = self.run_main(restart_seconds=93.5)
        self.assertIsNone(error)
        self.assertGreater(elapsed, 90)
        self.assertEqual(events.count('client_restart'), 1)
        self.assertEqual(load_refresh()['HANDOFF_WINDOW_NS'], 90 * 10**9)

    def test_expired_budget_fails_closed_without_retrying_a_pending_job(self):
        for failure in (lambda argv: subprocess.CalledProcessError(124, argv),
                        lambda argv: subprocess.TimeoutExpired(argv, 290),
                        lambda argv: subprocess.CalledProcessError(1, argv)):
            with self.subTest(failure=failure):
                events, error, _ = self.run_main(restart_seconds=280, restart_error=failure)
                self.assertIsInstance(error, Exception)
                self.assertEqual(events.count('client_restart'), 1)
                self.assertIn('block', events)
                self.assertIn('pending_job_snapshot', events)
                self.assertIn('failure_snapshot', events)
                self.assertIn('job=pending; client-state=activating', str(error))
                self.assertEqual(events[-2:], ['clear_nonce', 'clear_handoff'])

    def test_invalid_timers_still_use_the_legacy_finite_restart(self):
        events, error, _ = self.run_main(timer_output=b'TimeoutStartUSec=infinity\n',
                                         expected_budget=90)
        self.assertIsNone(error)
        self.assertEqual(events.count('client_restart'), 1)

    def test_failed_restrictive_block_never_reports_a_successful_restart(self):
        events, error, _ = self.run_main(block_rc=1,
            restart_error=lambda argv: subprocess.TimeoutExpired(argv, 290))
        self.assertIsInstance(error, ValueError)
        self.assertIn('block failed', str(error))
        self.assertEqual(events.count('client_restart'), 1)
        self.assertEqual(events[-2:], ['clear_nonce', 'clear_handoff'])


class EffectiveRestartBudget(unittest.TestCase):
    def test_effective_timer_sum_rounds_up_and_has_a_floor_and_cap(self):
        guard = load_refresh()
        for stop, start, expected in (
                ('1min 30s', '3min', 280), ('30s', '1min', 100),
                ('0', '0', 90), ('1s 1us', '80s', 92),
                ('500ms', '89.500001s', 101), ('110s', '180s', 300)):
            with self.subTest(stop=stop, start=start):
                raw = f'TimeoutStopUSec={stop}\nTimeoutStartUSec={start}\n'.encode()
                self.assertEqual(guard['parse_restart_budget'](raw), expected)

    def test_untrusted_or_excessive_show_falls_back_to_90(self):
        guard = load_refresh()
        good = b'TimeoutStopUSec=1min 30s\nTimeoutStartUSec=3min\n'
        bad = [b'', good[:-1], good + b'Extra=1s\n', good + good,
               b'x' * 1025, good.replace(b'3min', b'\xff')]
        for value in (b'infinity', b'-1s', b'NaN', b'1e3s', b'291s',
                      b'1d', b'1min junk', b'1s 2s', b'1.0000001us', b''):
            bad.append(b'TimeoutStopUSec=0\nTimeoutStartUSec=' + value + b'\n')
        for raw in bad:
            with self.subTest(raw=raw[:100]):
                with mock.patch.object(guard['subprocess'], 'run', return_value=
                        subprocess.CompletedProcess([], 0, raw, b'')):
                    self.assertEqual(guard['client_restart_budget'](), 90)
        for failure in (OSError('missing'), subprocess.TimeoutExpired('show', 5)):
            with mock.patch.object(guard['subprocess'], 'run', side_effect=failure):
                self.assertEqual(guard['client_restart_budget'](), 90)
        for rc, stderr in ((1, b''), (0, b'warning')):
            with mock.patch.object(guard['subprocess'], 'run', return_value=
                    subprocess.CompletedProcess([], rc, good, stderr)):
                self.assertEqual(guard['client_restart_budget'](), 90)

    def test_show_is_bounded_uses_effective_properties_and_clean_locale(self):
        guard = load_refresh()
        with mock.patch.object(guard['subprocess'], 'run', return_value=
                subprocess.CompletedProcess([], 0,
                    b'TimeoutStartUSec=3min\nTimeoutStopUSec=1min 30s\n', b'')) as run:
            self.assertEqual(guard['client_restart_budget'](), 280)
        argv = run.call_args.args[0]
        self.assertEqual(argv, ['/usr/bin/systemctl', 'show', 'aegis-client.service',
                                '-p', 'TimeoutStopUSec,TimeoutStartUSec', '--no-pager'])
        self.assertEqual(run.call_args.kwargs['timeout'], 5)
        self.assertEqual(run.call_args.kwargs['env']['LC_ALL'], 'C')

    def test_failure_observation_is_finite_and_never_retries_or_changes_pid1(self):
        guard = load_refresh()
        with mock.patch.object(guard['subprocess'], 'run', side_effect=
                subprocess.TimeoutExpired('show', 5)) as run:
            snapshot = guard['restart_failure_snapshot']()
        self.assertEqual(snapshot, 'job=unknown; client-state=unknown; guard-state=unknown')
        self.assertEqual(run.call_count, 2)
        for call, unit, properties in zip(run.call_args_list,
                ('aegis-client.service', 'aegis-device-egress-guard.service'),
                ('Job,ActiveState,SubState', 'ActiveState')):
            self.assertEqual(call.args[0], ['/usr/bin/systemctl', 'show', unit,
                                           '-p', properties, '--no-pager'])
            self.assertEqual(call.kwargs['timeout'], 5)

    def test_snapshot_only_reports_closed_labels_never_arbitrary_unit_output(self):
        guard = load_refresh()
        for raw, expected in (
                (b'Job=0\nActiveState=failed\nSubState=failed\n', 'job=none; client-state=failed'),
                (b'Job=42\nActiveState=activating\nSubState=start-post\n',
                 'job=pending; client-state=activating'),
                (b'Job=secret\nActiveState=secret\nSubState=secret\n',
                 'job=unknown; client-state=unknown'),
                (b'Job=42\nJob=43\nActiveState=active\nSubState=running\n',
                 'job=unknown; client-state=unknown')):
            with self.subTest(raw=raw):
                responses = [subprocess.CompletedProcess([], 0, raw, b''),
                             subprocess.CompletedProcess([], 0, b'ActiveState=active\n', b'')]
                with mock.patch.object(guard['subprocess'], 'run', side_effect=responses):
                    snapshot = guard['restart_failure_snapshot']()
                self.assertEqual(snapshot, expected + '; guard-state=active')
                self.assertNotIn('secret', snapshot)


if __name__ == '__main__':
    unittest.main()
