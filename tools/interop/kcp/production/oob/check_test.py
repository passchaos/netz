"""Exercise OOB audit rejection using real completed peer logs, never timing mocks."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from check import check
from run import summarize

SOURCE = None


class ReceiptAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads(SOURCE.read_text())
        cls.original['requested_conditions'] = ['loopback']
        cls.original['failures'] = []
        cls.original['trials'] = [t for t in cls.original['trials'] if t['condition'] == 'loopback']
        cls.original['summary'] = summarize(cls.original['trials'])

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'results.json'
        self.result = copy.deepcopy(self.original)
        snapshots = SOURCE.parent / 'source-snapshots'
        if snapshots.exists():
            shutil.copytree(snapshots, self.path.parent / 'source-snapshots')
        for trial in self.result['trials']:
            for role in ['client', 'server']:
                name = '{condition}-{mode}-{payload}-r{pair}-{protocol}-'.format(**trial) + role + '.log'
                shutil.copyfile(SOURCE.parent / name, self.path.parent / name)

    def audit(self):
        self.path.write_text(json.dumps(self.result))
        return check(self.path)

    def test_completed_real_receipts(self):
        self.assertEqual(len(self.result['trials']), self.audit()['verified_bursts'])

    def test_missing_trial(self):
        self.result['trials'].pop()
        with self.assertRaisesRegex(ValueError, 'missing requested'):
            self.audit()

    def test_duplicate_trial(self):
        self.result['trials'].append(copy.deepcopy(self.result['trials'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate trial'):
            self.audit()

    def test_edited_peer_receipt(self):
        self.result['trials'][0]['records']['server']['oob']['delivered'] += 1
        with self.assertRaisesRegex(ValueError, 'original peer log differs'):
            self.audit()

    def test_consistently_forged_bitmap(self):
        trial = self.result['trials'][0]
        for role in ['client', 'server']:
            oob = trial['records'][role]['oob']
            bitmap = bytearray.fromhex(oob['bitmap'])
            bitmap[0] ^= 1
            oob['bitmap'] = bitmap.hex()
            name = '{condition}-{mode}-{payload}-r{pair}-{protocol}-'.format(**trial) + role + '.log'
            log = self.path.parent / name
            lines = [json.dumps(trial['records'][role]) if line.startswith('{"protocol":')
                     else line for line in log.read_text().splitlines()]
            log.write_text('\n'.join(lines) + '\n')
        with self.assertRaisesRegex(ValueError, 'bitmap count differs'):
            self.audit()

    def test_invented_summary(self):
        self.result['summary'][0]['metrics']['completion_ms']['paired_speedup'] += 1
        with self.assertRaisesRegex(ValueError, 'paired statistics differ'):
            self.audit()

    def test_smoke_cannot_qualify(self):
        self.result['quick'] = True
        with self.assertRaisesRegex(ValueError, 'smoke does not establish'):
            self.audit()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    SOURCE = parser.parse_args().results
    unittest.main(argv=['check_test'], verbosity=2)
