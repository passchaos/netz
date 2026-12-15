#!/usr/bin/env python3
"""Real process failures must survive cleanup and invalid binaries fail early."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('production_run',Path(__file__).with_name('run.py'))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

class RunnerTests(unittest.TestCase):
    def test_peer_error_survives_cleanup_of_already_exited_server(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            peer = root/'failing-peer'
            peer.write_text('#!/bin/sh\necho peer-startup-failed >&2\nexit 7\n')
            peer.chmod(0o755)
            cpu = sorted(os.sched_getaffinity(0))[0]
            with self.assertRaisesRegex(RuntimeError,'client failed:.*peer-startup-failed'):
                run.udp.trial(peer,root,'loopback','bulk',64,65536,1,0,1,'go',[cpu,cpu,cpu])
            self.assertIn('peer-startup-failed',(root/'loopback-bulk-64-r1-go-server.log').read_text())

    def test_nonexecutable_snapshot_is_rejected_before_trials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            peer = root/'copied-peer'
            peer.write_bytes(b'copied without executable mode')
            peer.chmod(0o644)
            output = root/'results'
            result = subprocess.run([sys.executable,str(Path(__file__).with_name('run.py')),str(peer),str(peer),'--output',str(output)],text=True,capture_output=True)
            self.assertNotEqual(0,result.returncode)
            self.assertIn('not executable',result.stderr)
            self.assertEqual([],list(output.iterdir()))

if __name__=='__main__':
    unittest.main()
