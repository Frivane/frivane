#!/usr/bin/env python3
"""D1 (CHG-2026-11-14-21): a vanished aegis-tun0 must be recognised the same way on
every CPython. Up to 3.13 socket.if_nametoindex() raised a bare
OSError('no interface with this name') with errno None; 3.14 (Ubuntu 26.04)
raises OSError(ENODEV, 'No such device'). The monitor used to match only the
first shape, so on 26.04 every client stop, restart and shutdown revoked with
foreign_policy_drift and the next boot kept systemd-networkd down.

These tests drive the real foreign-policy read (verified_owned_tables) with
each error form and hand its exception to the real monitor classifier.
"""
import errno
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/lib'))
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import aegis_auto_foreign_policy as policy
import aegis_auto_foreign_monitor as monitor
import test_auto_device_role_monitor as device_role

# The exact forms CPython produces for a name with no interface.
PY312_FORM = lambda: OSError('no interface with this name')        # errno None, <= 3.13
PY314_FORM = lambda: OSError(errno.ENODEV, 'No such device')         # 3.14
ENXIO_FORM = lambda: OSError(errno.ENXIO, 'No such device or address')
ABSENT_FORMS = {'py312': PY312_FORM, 'py314': PY314_FORM, 'enxio': ENXIO_FORM}
NFT = {'nftables': [{'table': {'family': 'inet', 'name': 'aegis_device_guard'}}]}


def real_policy_failure(nametoindex, nameindex=((1, 'lo'),)):
    """The exception the real policy read raises for this kernel view.

    `nameindex` is the kernel's interface list, or an exception that the
    enumeration itself raises.
    """
    enumerate_kwargs = ({'side_effect': nameindex} if isinstance(nameindex, BaseException)
                        else {'return_value': list(nameindex)})
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp) / 'device-guard.conf'
        state.write_bytes(b'schema=aegis_device_guard_v2\n')
        Path(str(state) + '.capture-binding').write_text(json.dumps({'ifindex': 7}))
        with mock.patch.object(policy, 'trusted_read', lambda path, *_a: Path(path).read_bytes()), \
             mock.patch.object(policy.socket, 'if_nametoindex', side_effect=nametoindex), \
             mock.patch.object(policy.socket, 'if_nameindex', **enumerate_kwargs):
            try:
                policy.verified_owned_tables(NFT, state)
            except Exception as error:  # noqa: BLE001 - the classifier decides
                return error
    raise AssertionError('a vanished capture interface must not pass the normal proof')


def raising(form):
    def nametoindex(_name):
        raise form()
    return nametoindex


class VanishedCaptureInterface(unittest.TestCase):
    def policy_failure(self, nametoindex, nameindex=((1, 'lo'),)):
        return real_policy_failure(nametoindex, nameindex)

    def test_vanished_tun_is_a_stale_receipt_on_every_python(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                failure = self.policy_failure(raising(form))
                self.assertTrue(monitor._stale_capture_receipt(failure),
                                '%s form must be a stale capture receipt: %r' % (name, failure))

    def test_unreadable_but_listed_tun_is_not_stale(self):
        # Present in the kernel list, yet if_nametoindex fails: never "vanished".
        for name, form in (('eperm', lambda: OSError(errno.EPERM, 'Operation not permitted')),
                           ('py312', PY312_FORM)):
            with self.subTest(form=name):
                failure = self.policy_failure(raising(form),
                                              nameindex=((1, 'lo'), (7, 'aegis-tun0')))
                self.assertFalse(monitor._stale_capture_receipt(failure))

    def test_a_different_live_tun_is_not_stale(self):
        failure = self.policy_failure(lambda _n: 9, nameindex=((1, 'lo'), (9, 'aegis-tun0')))
        self.assertIsInstance(failure, policy.ForeignPolicyRefused)
        self.assertFalse(monitor._stale_capture_receipt(failure))

    def test_text_or_shape_alone_never_makes_a_stale_receipt(self):
        # Classification is by type, never by message text or exception shape.
        for failure in (policy.ForeignPolicyRefused('capture numeric binding lost its live interface'),
                        PY312_FORM(), PY314_FORM(), ENXIO_FORM()):
            with self.subTest(failure=repr(failure)):
                self.assertFalse(monitor._stale_capture_receipt(failure))


LISTED_TUN = ((1, 'lo'), (7, 'aegis-tun0'))
ENUMERATION_FAILURE = OSError(errno.ENOBUFS, 'No buffer space available')


class AbsenceNeedsTheKernelList(unittest.TestCase):
    """reviewer_a review (14 Nov 11:01Z): errno alone never proves absence. ENODEV or
    ENXIO from if_nametoindex while if_nameindex still lists aegis-tun0, or a
    failed enumeration, is a refusal and never a stale capture receipt."""

    def test_errno_gone_while_the_kernel_still_lists_the_tun(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                with mock.patch.object(policy.socket, 'if_nametoindex', side_effect=raising(form)), \
                     mock.patch.object(policy.socket, 'if_nameindex', return_value=list(LISTED_TUN)):
                    with self.assertRaises(OSError):
                        policy.interface_index('aegis-tun0')
                failure = real_policy_failure(raising(form), nameindex=LISTED_TUN)
                self.assertNotIsInstance(failure, policy.CaptureInterfaceVanished)
                self.assertFalse(monitor._stale_capture_receipt(failure))

    def test_failed_enumeration_never_means_vanished(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                with mock.patch.object(policy.socket, 'if_nametoindex', side_effect=raising(form)), \
                     mock.patch.object(policy.socket, 'if_nameindex', side_effect=ENUMERATION_FAILURE):
                    with self.assertRaises(OSError):
                        policy.interface_index('aegis-tun0')
                failure = real_policy_failure(raising(form), nameindex=ENUMERATION_FAILURE)
                self.assertFalse(monitor._stale_capture_receipt(failure))

    def test_absence_needs_both_the_error_and_the_list(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                with mock.patch.object(policy.socket, 'if_nametoindex', side_effect=raising(form)), \
                     mock.patch.object(policy.socket, 'if_nameindex', return_value=[(1, 'lo')]):
                    self.assertIsNone(policy.interface_index('aegis-tun0'))


class Python314StopWindow(device_role.DeviceRole):
    """The device client stop window with the failure the real policy raises."""

    def real_failure(self, form):
        return real_policy_failure(raising(form))

    def stop_window(self, failure, **kwargs):
        # The harness's kernel view: no aegis-tun0 (3.14 form for the monitor's own probe).
        with mock.patch.object(monitor.socket, 'if_nameindex', return_value=[(1, 'lo')]):
            return self._stop_window(failure=failure, **kwargs)

    def test_python314_vanished_tun_defers_inside_the_stop_window(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                monitor._device_stop_reset()
                self.assertIs(self.stop_window(self.real_failure(form)), monitor.DEFERRED)
        monitor._device_stop_reset()

    def test_python314_vanished_tun_still_refuses_past_the_window(self):
        monitor._device_stop_reset()
        failure = self.real_failure(PY314_FORM)
        self.assertIs(self.stop_window(failure, now=100.0), monitor.DEFERRED)
        self.assertTrue(self.stop_window(failure, now=130.5).startswith('refused: '))
        monitor._device_stop_reset()


    def test_listed_tun_with_errno_gone_never_opens_the_window(self):
        for name, form in ABSENT_FORMS.items():
            with self.subTest(form=name):
                monitor._device_stop_reset()
                result = self._stop_window(failure=self.real_failure(form),
                                           nametoindex=raising(form), nameindex=list(LISTED_TUN))
                self.assertIsNot(result, monitor.DEFERRED)
                self.assertTrue(result.startswith('refused: '), result)
        monitor._device_stop_reset()

    def test_failed_enumeration_never_opens_the_window(self):
        monitor._device_stop_reset()
        result = self._stop_window(failure=self.real_failure(PY314_FORM),
                                   nametoindex=raising(PY314_FORM), nameindex=ENUMERATION_FAILURE)
        self.assertIsNot(result, monitor.DEFERRED)
        monitor._device_stop_reset()


# Only the tests above run here; DeviceRole's own tests run in their module.
for _name in dir(device_role.DeviceRole):
    if _name.startswith('test_'):
        setattr(Python314StopWindow, _name, None)


if __name__ == '__main__':
    unittest.main()
