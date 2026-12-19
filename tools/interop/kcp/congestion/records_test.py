import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("startup_records", Path(__file__).with_name("records.py"))
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)


class StartupReceipts(unittest.TestCase):
    def test_request_bounds(self):
        self.assertEqual(records.requested([10, 64]), {"initial_window": 10, "slow_start_threshold": 64})
        for value in ([0, 64], [257, 64], [10, 1], [10, 65536], [True, 64], [10]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                records.requested(value)

    def test_override_requires_actual_receipt(self):
        with self.assertRaises(ValueError):
            records.validate(None, records.requested([10, 64]), True)
        records.validate(None, None, True)
        records.validate(None, None, False)

    def test_wrong_threshold_and_unverified_connection_rejected(self):
        for value in ({"initial_window": 10, "slow_start_threshold": 128, "verified_connections": 1},
                      {"initial_window": 10, "slow_start_threshold": 64, "verified_connections": 0}):
            with self.assertRaises(ValueError):
                records.validate(value, records.requested([10, 64]), True)

    def test_raw_duplicate_and_invalid_counts_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "peer.log"
            valid = {"congestion_startup": {"initial_window": 10, "slow_start_threshold": 64, "verified_connections": 1}}
            path.write_text(json.dumps(valid) + "\n")
            self.assertEqual(records.record(path), valid["congestion_startup"])
            path.write_text((json.dumps(valid) + "\n") * 2)
            with self.assertRaises(ValueError):
                records.record(path)
            valid["congestion_startup"]["verified_connections"] = 2
            path.write_text(json.dumps(valid) + "\n")
            with self.assertRaises(ValueError):
                records.record(path)
            self.assertEqual(records.record(path, 2), valid["congestion_startup"])
            records.validate(valid["congestion_startup"], records.requested([10, 64]), True, 2)
            with self.assertRaises(ValueError):
                records.validate(valid["congestion_startup"], records.requested([10, 64]), True, 1)
            records.validate(None, None, True, 2)
            with self.assertRaises(ValueError):
                records.validate(None, records.requested([10, 64]), True, 2)


if __name__ == "__main__":
    unittest.main()
