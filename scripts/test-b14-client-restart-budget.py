#!/usr/bin/env python3
"""The client restart budget and the authority's reset-failed.

systemd 255 grows RestartSec toward RestartMaxDelaySec by
service_restart_usec_next (v255 src/core/service.c): the first pause is the
floor, later pauses are floor * (cap/floor) ** ((n-1)/steps), and past
RestartSteps the pause is the cap. On that progression a two-minute outage
still has a start inside the burst, and the burst does not fit in the 180s
window, so it does not stop the loop. systemd before 254 ignores
RestartSteps: forty failures at the 2s floor reach the burst in about 80s.
That failed state is not final; the listening authority reset-failed.
Restart=on-failure leaves a BindsTo stop (success) down; the authority
queues the client again.
"""

import unittest
from pathlib import Path

UNIT = Path(__file__).resolve().parents[1] / "packaging/systemd/aegis-client.service"
OUTAGE_S = 60.0


def unit_entries(path):
    found = {}
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("["):
            continue
        key, value = line.split("=", 1)
        found[key] = value.strip()
    return found


def pause_seconds(n_restarts_next, floor, steps, cap):
    """systemd 255 service_restart_usec_next, in seconds."""
    if (n_restarts_next <= 1 or steps == 0 or floor == 0 or
            cap == float("inf") or floor >= cap):
        return floor
    if n_restarts_next > steps:
        return cap
    return floor * (cap / floor) ** ((n_restarts_next - 1) / steps)


def start_times(pauses, floor_only):
    """Start 1 at t=0. pauses[n-1] is the wait before start n+1, n = n_restarts_next."""
    moment = 0.0
    times = [0.0]
    for index, pause in enumerate(pauses, start=1):
        if floor_only:
            pause = pauses[0]
        moment += pause
        times.append(moment)
        if moment > 180:
            break
        if index > 80:
            break
    return times


class ClientRestartBudget(unittest.TestCase):
    def setUp(self):
        self.unit = unit_entries(UNIT)
        self.floor = float(self.unit["RestartSec"])
        self.steps = int(self.unit["RestartSteps"])
        self.cap = float(self.unit["RestartMaxDelaySec"])
        self.burst = int(self.unit["StartLimitBurst"])
        self.interval = float(self.unit["StartLimitIntervalSec"])

    def test_the_unit_keeps_on_failure_and_the_two_second_floor(self):
        self.assertEqual(self.unit["Restart"], "on-failure")
        self.assertNotEqual(self.unit["Restart"], "always")
        self.assertEqual(self.floor, 2.0)
        self.assertGreater(self.steps, 1)
        self.assertGreater(self.cap, self.floor)
        self.assertGreater(self.interval, OUTAGE_S)
        self.assertGreater(self.burst, 5)

    def test_sixty_seconds_at_the_floor_still_has_a_start(self):
        # Steps ignored: every wait is RestartSec. Start k is at (k-1)*floor.
        starts = [index * self.floor for index in range(self.burst)]
        self.assertLessEqual(OUTAGE_S, starts[-1])
        still_allowed = [moment for moment in starts if moment >= OUTAGE_S]
        self.assertTrue(still_allowed)
        self.assertLessEqual(still_allowed[0] - starts[0], self.interval)
        # The next start after the burst is refused, and that refusal is
        # after the outage the budget has to survive.
        refused_at = self.burst * self.floor
        self.assertGreater(refused_at, OUTAGE_S)

    def test_the_pause_grows_from_the_floor_to_the_cap(self):
        pauses = [pause_seconds(n, self.floor, self.steps, self.cap)
                  for n in range(1, self.steps + 3)]
        self.assertEqual(pauses[0], self.floor)
        self.assertGreater(pauses[1], pauses[0])
        self.assertLessEqual(pauses[-1], self.cap)
        self.assertEqual(pauses[-1], self.cap)
        for earlier, later in zip(pauses, pauses[1:]):
            self.assertGreaterEqual(later + 1e-9, earlier)
        times = start_times(pauses, floor_only=False)
        recoverable = [index for index, moment in enumerate(times, start=1)
                       if moment >= OUTAGE_S]
        self.assertTrue(recoverable)
        self.assertLessEqual(recoverable[0], self.burst)
        self.assertLessEqual(times[recoverable[0] - 1], self.interval)

    def test_growing_pause_does_not_exhaust_the_burst_in_the_window(self):
        pauses = [pause_seconds(n, self.floor, self.steps, self.cap)
                  for n in range(1, self.burst + 2)]
        times = start_times(pauses, floor_only=False)
        in_window = [moment for moment in times if moment <= self.interval]
        self.assertLess(len(in_window), self.burst)
        two_minutes = [index for index, moment in enumerate(times, start=1)
                       if moment >= 150.0]
        self.assertTrue(two_minutes)
        self.assertLessEqual(two_minutes[0], self.burst)

    def test_floor_only_burst_ends_before_two_minutes(self):
        # systemd before 254. The authority must reset-failed; the unit
        # comment is the same contract.
        refused_at = self.burst * self.floor
        self.assertLess(refused_at, 120.0)
        self.assertGreater(refused_at, 60.0)
        text = UNIT.read_text()
        self.assertIn("before 254", text)
        self.assertIn("reset-failed", text)
        self.assertNotIn("still stops", text)


if __name__ == "__main__":
    unittest.main()
