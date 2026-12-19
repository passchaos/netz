"""Reject inherited pacing and forged actual connection policy receipts."""
import json
from pathlib import Path
import tempfile
import unittest
import policy


class PolicyTest(unittest.TestCase):
    def test_stock_go_cannot_report_native_pacing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trial = dict(condition='loopback', mode='echo', payload=64, pair=1,
                         protocol='go_cc', implementation='kcp-go')
            receipt = dict(enabled=False, max_bytes_per_second=0, burst_packets=10,
                           queue_packets=64, max_queue_delay_ms=10, verified_connections=1)
            for role in ('client', 'server'):
                (root / f'loopback-echo-64-r1-go_cc-{role}.log').write_text(json.dumps({'pacing': receipt}) + '\n')
            with self.assertRaises(ValueError):
                policy.peer_records(root, trial, None)

    def test_environment_clears_inherited_settings(self):
        base = {'PATH': '/bin', 'NETZ_KCP_PACING': '1', 'NETZ_KCP_PACING_RATE': '999'}
        self.assertEqual(policy.environment(base, None), {'PATH': '/bin'})
        self.assertEqual(policy.environment(base, 0), {'PATH': '/bin', 'NETZ_KCP_PACING': '1', 'NETZ_KCP_PACING_RATE': '0'})
        self.assertEqual(base['NETZ_KCP_PACING_RATE'], '999')

    def test_invalid_rate_is_rejected(self):
        for value in (-1, 18446744073709551616, True, 1.5):
            with self.assertRaises(ValueError):
                policy.environment({}, value)

    def test_actual_policy_requires_each_connection_and_exact_numeric_types(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'peer.log'
            receipt = dict(enabled=True, max_bytes_per_second=1250000, burst_packets=10,
                           queue_packets=64, max_queue_delay_ms=10, verified_connections=64)
            path.write_text(json.dumps({'pacing': receipt}) + '\n')
            self.assertEqual(policy.record(path, 1250000, 64, True), receipt)
            for changes in ({'verified_connections': 1}, {'max_bytes_per_second': 0}, {'enabled': 1}):
                path.write_text(json.dumps({'pacing': {**receipt, **changes}}) + '\n')
                with self.assertRaises(ValueError):
                    policy.record(path, 1250000, 64, True)
            path.write_text('')
            self.assertIsNone(policy.record(path, None, 64))
            with self.assertRaises(ValueError):
                policy.record(path, 0, 64)
            path.write_text((json.dumps({'pacing': receipt}) + '\n') * 2)
            with self.assertRaises(ValueError):
                policy.record(path, 1250000, 64, True)


if __name__ == '__main__':
    unittest.main()
