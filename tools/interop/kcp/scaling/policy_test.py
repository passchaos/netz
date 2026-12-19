"""Policy qualification must reject altered settings and raw completion records."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('scaling_check', Path(__file__).with_name('check.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
policy = checker.scaling.fec_policy


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'results.json'
        trials = []
        for fec in [False, True]:
            for version in ['native_shared', 'native_isolated', 'go']:
                records, resources = {}, {}
                actual = policy.expected(None, fec and version != 'go', 1)
                for role in ['client', 'server']:
                    records[role] = dict(protocol=version, role=role, connections=1, iterations=1,
                                         payload_bytes=64, total_bytes=64, checksum=checker.scaling.checksum(1, 1, 64),
                                         elapsed_ns=1000000, p50_ns=10000, p99_ns=20000,
                                         sent_bytes=100, received_bytes=100)
                    resources[role] = dict(exit_code=0, user_s=0.01, system_s=0.01,
                                           process_peak_rss_kib=2048, rss_samples=4)
                    text = (json.dumps({'fec_policy': actual}) + '\n') if version != 'go' else ''
                    self.log(fec, version, role).write_text(text + json.dumps(records[role]) + '\n')
                trials.append(dict(version=version, count=1, iterations=1, payload=64, fec=fec, pair=1,
                                   records=records, resources=resources,
                                   fec_policies=dict.fromkeys(['client', 'server'], actual),
                                   aggregate_mib_s=64 * 1000 / 1048576))
        self.result = dict(schema=3, pairs=1, iterations=1, counts=[1], payloads=[64], fec_profiles=['off', 'on'],
                           native_fec_policy=None, rss_source='proc_status_VmHWM_after_exec', failures=[],
                           trials=trials, summary=checker.scaling.summary(trials))

    def log(self, fec=True, version='native_shared', role='client'):
        return self.path.parent / f'n1-p64-fec{int(fec)}-r1-{version}-{role}.log'

    def check(self, result=None):
        self.path.write_text(json.dumps(result or self.result))
        with patch.object(sys, 'argv', ['check.py', str(self.path)]), contextlib.redirect_stdout(io.StringIO()):
            checker.main()

    def test_valid_complete_and_legacy_schema(self):
        self.check()
        legacy = copy.deepcopy(self.result)
        legacy['schema'] = 2
        for trial in legacy['trials']:
            del trial['fec_policies']
        legacy['summary'] = checker.scaling.summary(legacy['trials'])
        self.check(legacy)

    def test_missing_and_duplicate_policy_records(self):
        path = self.log()
        original = path.read_text()
        path.write_text(original.split('\n', 1)[1])
        with self.assertRaisesRegex(ValueError, 'missing FEC'):
            self.check()
        path.write_text(original.split('\n', 1)[0] + '\n' + original)
        with self.assertRaisesRegex(ValueError, 'duplicate FEC'):
            self.check()

    def test_requested_policy_and_verified_count_must_match_actual(self):
        forged = copy.deepcopy(self.result)
        forged['native_fec_policy'] = policy.requested([500, 100, 10, 500])
        with self.assertRaisesRegex(ValueError, 'actual FEC policy'):
            self.check(forged)
        path = self.log()
        text = path.read_text().replace('"verified_connections": 1', '"verified_connections": 0')
        path.write_text(text)
        forged = copy.deepcopy(self.result)
        forged['trials'][3]['fec_policies']['client']['verified_connections'] = 0
        with self.assertRaisesRegex(ValueError, 'actual FEC policy'):
            self.check(forged)

    def test_forged_completed_timing_and_missing_peer_are_rejected(self):
        forged = copy.deepcopy(self.result)
        forged['trials'][0]['records']['client']['elapsed_ns'] *= 2
        forged['trials'][0]['aggregate_mib_s'] /= 2
        forged['summary'] = checker.scaling.summary(forged['trials'])
        with self.assertRaisesRegex(ValueError, 'raw completed'):
            self.check(forged)
        forged = copy.deepcopy(self.result)
        del forged['trials'][0]['records']['server']
        with self.assertRaisesRegex(ValueError, 'missing peer'):
            self.check(forged)

    def test_bounds_and_environment_isolation(self):
        requested = policy.requested([500, 100, 10, 500])
        for values in [[0, 100, 1, 0], [60001, 100, 1, 0], [5, 0, 1, 0],
                       [5, 100, 0, 0], [5, 100, 11, 0], [5, 100, 1, 60001]]:
            with self.assertRaises(ValueError):
                policy.requested(values)
        base = {**dict.fromkeys(policy.ENVIRONMENT.values(), '99999'), 'PATH': '/bin'}
        self.assertEqual({'PATH': '/bin'}, policy.environment(base, requested, False))
        self.assertEqual({'PATH': '/bin'}, policy.environment(base, None, True))
        actual = policy.environment(base, requested, True)
        self.assertEqual('500', actual['NETZ_KCP_FEC_GROUP_AGE_MS'])
        self.assertEqual('/bin', actual['PATH'])

    def test_boolean_counts_and_invalid_requested_metadata_are_rejected(self):
        actual = policy.expected(None, True, 1)
        actual['verified_connections'] = True
        with self.assertRaisesRegex(ValueError, 'numeric types'):
            policy.validate(actual, None, True, 1, required=True)
        requested = {**policy.DEFAULT, 'max_group_age_ms': 0}
        with self.assertRaisesRegex(ValueError, 'bounds'):
            policy.validate(policy.expected(requested, True, 1), requested, True, 1, required=True)

    def test_requested_startup_requires_matching_raw_receipts(self):
        startup = checker.scaling.startup_records
        configured = startup.requested([10, 64])
        for trial in self.result['trials']:
            count = trial['count']
            actual = None if trial['version'] == 'go' else {**configured, 'verified_connections': count}
            trial['startup_configs'] = dict.fromkeys(['client', 'server'], actual)
            if trial['version'] != 'go':
                for role in ['client', 'server']:
                    path = self.log(trial['fec'], trial['version'], role)
                    path.write_text(path.read_text() + json.dumps({'congestion_startup': actual}) + '\n')
        self.result.update(native_startup=configured, reference_startup=startup.DEFAULT)
        self.check()
        forged = copy.deepcopy(self.result)
        forged['trials'][0]['startup_configs']['client']['slow_start_threshold'] = 128
        with self.assertRaisesRegex(ValueError, 'raw startup'):
            self.check(forged)
        forged = copy.deepcopy(self.result)
        forged['native_startup']['slow_start_threshold'] = 128
        with self.assertRaisesRegex(ValueError, 'actual native startup'):
            self.check(forged)
        forged = copy.deepcopy(self.result)
        forged['reference_startup']['slow_start_threshold'] = 3
        with self.assertRaisesRegex(ValueError, 'stock Go startup'):
            self.check(forged)


if __name__ == '__main__':
    unittest.main()
