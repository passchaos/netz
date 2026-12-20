"""Boundary examples for shared-link service across a capacity change."""
import unittest

from link import Schedule, STEPS, work_ns_bytes


class ScheduleTest(unittest.TestCase):
    def test_waits_for_both_payload_directions(self):
        link = Schedule(2, step=True)
        link.observe(0, 0, 1200, 20, 0)
        link.observe(1, 1, 1200, 40, 0)
        self.assertFalse(link.steps)
        link.observe(1, 0, 1200, 60, 0)
        self.assertEqual(link.steps, [(60 + offset, rate) for offset, rate in STEPS])

    def test_packet_continues_serializing_when_the_rate_falls(self):
        link = Schedule(1, step=True)
        link.observe(0, 0, 1200, 0, 0)
        start = 399_600_000  # 500 bytes before the cut, then 800 us for the rest.
        self.assertEqual(link.finish(start, 1000), 400_800_000)
        self.assertEqual(work_ns_bytes(start, 400_800_000, link.steps), 1_000_000_000_000)

    def test_packet_finishes_at_the_higher_rate_after_the_rise(self):
        link = Schedule(1, step=True)
        link.observe(0, 0, 1200, 0, 0)
        start = 899_600_000  # 250 bytes before the rise and another 750 after it.
        self.assertEqual(link.finish(start, 1000), 900_400_000)
        self.assertEqual(work_ns_bytes(start, 900_400_000, link.steps), 1_000_000_000_000)


if __name__ == '__main__':
    unittest.main()
