"""The controller's resident peak must not become the child's RSS result."""
from pathlib import Path
import shutil
import subprocess
import time
import unittest
from resources import wait_peers


class ResourcesTest(unittest.TestCase):
    def test_small_exec_after_large_controller(self):
        padding = bytearray(64 * 1024 * 1024)
        for i in range(0, len(padding), 4096):
            padding[i] = 1
        binary = Path(shutil.which('sleep')).resolve()
        child = subprocess.Popen([str(binary), '0.2'])
        try:
            result = wait_peers({'child': child}, binary, time.monotonic() + 5)['child']
        finally:
            if child.returncode is None:
                child.kill()
                child.wait()
        self.assertEqual(result['exit_code'], 0)
        self.assertGreater(result['rss_samples'], 0)
        self.assertGreater(result['process_peak_rss_kib'], 0)
        self.assertLess(result['process_peak_rss_kib'], 16 * 1024)
        self.assertGreater(result['max_rss_kib'], 64 * 1024)


if __name__ == '__main__':
    unittest.main()
