"""Reject forged rate, raw-log and resource evidence in completed matrices."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('production_check', Path(__file__).with_name('check.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'results.json'
        trials = []
        for implementation, protocol, policy in [('netz', 'native_immediate', 'before_arq'), ('kcp-go', 'go', 'after_arq')]:
            config = {'bytes_per_second': 1024, 'burst_bytes': 64, 'policy': policy}
            records, resources = {}, {}
            for role in ['client', 'server']:
                records[role] = {
                    'protocol': protocol, 'role': role, 'mode': 'bulk', 'payload_bytes': 32768,
                    'iterations': 1, 'warmup': 0, 'total_bytes': 4096,
                    'checksum': checker.run.udp.expected_checksum('bulk', 1, 32768, 4096, 0),
                    'elapsed_ns': 4_000_000_000, 'sent_bytes': 5000, 'received_bytes': 5000,
                    'sent_datagrams': 8, 'received_datagrams': 8,
                }
                resources[role] = {'exit_code': 0, 'user_s': 0.01, 'system_s': 0.01,
                                   'max_rss_kib': 99999, 'process_peak_rss_kib': 2048, 'rss_samples': 4}
                log = self.path.parent / f'loopback-bulk-32768-r1-{protocol}-{role}.log'
                log.write_text(json.dumps({'write_rate': config}) + '\n' + json.dumps(records[role]) + '\n')
            trials.append({
                'condition': 'loopback', 'mode': 'bulk', 'payload': 32768, 'fec': False, 'congestion': False,
                'pair': 1, 'implementation': implementation, 'protocol': protocol,
                'records': records, 'resources': resources, 'write_rate_configs': dict.fromkeys(['client', 'server'], config),
                'throughput_mib_s': 4096 / 4 / 1048576,
            })
        self.result = {
            'failures': [], 'quick': True, 'requested_pairs': 1, 'requested_conditions': ['loopback'],
            'requested_cases': ['bulk'], 'requested_fec': ['off'], 'requested_congestion': ['off'],
            'write_rate': {'bytes_per_second': 1024, 'burst_bytes': 64},
            'rss_scope': 'executable-verified per-process VmHWM', 'trials': trials,
            'summary': checker.run.summarize(trials),
        }

    def check(self, result=None):
        self.path.write_text(json.dumps(result if result is not None else self.result))
        with contextlib.redirect_stdout(io.StringIO()):
            checker.check(self.path, False)

    def test_valid_matrix_and_missing_peer_rss(self):
        self.check()
        self.assertEqual(self.result['summary'][0]['netz_rss_kib'], 4096)
        for field, value in [('process_peak_rss_kib', None), ('rss_samples', 0)]:
            forged = copy.deepcopy(self.result)
            forged['trials'][0]['resources']['client'][field] = value
            with self.assertRaisesRegex(ValueError, 'missing verified RSS'):
                self.check(forged)

    def test_wrong_effective_rate_and_raw_configuration(self):
        forged = copy.deepcopy(self.result)
        forged['trials'][0]['write_rate_configs']['client']['bytes_per_second'] = 2048
        with self.assertRaisesRegex(ValueError, 'configuration differs'):
            self.check(forged)
        log = self.path.parent / 'loopback-bulk-32768-r1-native_immediate-client.log'
        log.write_text('{"write_rate":{"bytes_per_second":2048,"burst_bytes":64,"policy":"before_arq"}}\n')
        with self.assertRaisesRegex(ValueError, 'raw write rate'):
            self.check()

    def test_completed_bytes_cannot_precede_native_rate_budget(self):
        forged = copy.deepcopy(self.result)
        client = forged['trials'][0]['records']['client']
        client['elapsed_ns'] = 100_000_000
        forged['trials'][0]['throughput_mib_s'] = 4096 * 10 / 1048576
        forged['summary'] = checker.run.summarize(forged['trials'])
        with self.assertRaisesRegex(ValueError, 'token budget'):
            self.check(forged)

    def test_duplicate_raw_configuration_is_rejected(self):
        log = self.path.parent / 'loopback-bulk-32768-r1-native_immediate-client.log'
        log.write_text(log.read_text() * 2)
        with self.assertRaisesRegex(RuntimeError, 'duplicate write rate'):
            self.check()

    def test_fabricated_completed_timing_is_rejected(self):
        forged = copy.deepcopy(self.result)
        forged['trials'][0]['records']['client']['elapsed_ns'] = 8_000_000_000
        forged['trials'][0]['throughput_mib_s'] /= 2
        forged['summary'] = checker.run.summarize(forged['trials'])
        with self.assertRaisesRegex(ValueError, 'raw completed transfer'):
            self.check(forged)


if __name__ == '__main__':
    unittest.main()
