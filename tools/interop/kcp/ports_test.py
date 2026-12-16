"""Real UDP port ownership across relay creation and peer startup."""
import errno
import json
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import benchmark


class PortsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.ports = {}
        self.peers = []
        self.cpu = next(iter(os.sched_getaffinity(0)))

    def assert_held(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            with self.assertRaises(OSError) as raised:
                probe.bind(('127.0.0.1', port))
            self.assertEqual(raised.exception.errno, errno.EADDRINUSE)

    def assert_free(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(('127.0.0.1', port))

    def relay_type(self):
        test = self
        original = benchmark.Relay

        class InspectRelay(original):
            def __init__(self, client, server, *args, **kwargs):
                test.ports = {'client': client, 'server': server}
                test.assert_held(client)
                test.assert_held(server)
                super().__init__(client, server, *args, **kwargs)
                test.assertNotIn(self.port, (client, server))

        return InspectRelay

    def peer(self, args, stdout, stderr):
        role, protocol, own = args[4], args[5], int(args[6])
        if role == 'server':
            self.assert_held(self.ports['client'])
        else:
            self.assert_held(self.ports['server'])
        # Binding the actual peer port succeeds only after its reservation is
        # released. The other endpoint remains protected or is already bound.
        bound = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(bound.close)
        bound.bind(('127.0.0.1', own))
        process = SimpleNamespace(pid=2147483647, returncode=None, bound=bound)
        self.peers.append(process)
        record = {'protocol': protocol, 'role': role, 'mode': 'bulk', 'iterations': 1,
                  'warmup': 0, 'payload_bytes': 64, 'total_bytes': 64,
                  'checksum': benchmark.expected_checksum('bulk', 1, 64, 64, 0),
                  'sent_bytes': 128, 'received_bytes': 128, 'elapsed_ns': 1000}
        stdout.write(json.dumps(record) + '\n')
        stdout.flush()
        return process

    def collect(self, processes, binary, deadline):
        for peer in self.peers:
            peer.returncode = 0
            peer.bound.close()
        return {role: {'exit_code': 0, 'user_s': 0, 'system_s': 0, 'max_rss_kib': 1}
                for role in processes}

    def trial(self):
        return benchmark.trial(Path('/unused-peer'), Path(self.directory.name), 'rtt20',
                               'bulk', 64, 64, 1, 0, 1, 'native_immediate', [self.cpu] * 3,
                               resource_collector=self.collect)

    def test_relay_cannot_claim_reserved_peer_ports_and_release_is_per_role(self):
        with patch.object(benchmark, 'Relay', self.relay_type()), \
                patch.object(benchmark.subprocess, 'Popen', self.peer), \
                patch.object(benchmark.os, 'kill'), \
                patch.object(benchmark.os, 'wait4', return_value=(2147483647, 9, None)), \
                patch.object(benchmark.time, 'sleep'):
            self.trial()
        self.assertEqual(len(self.peers), 2)
        for port in self.ports.values():
            self.assert_free(port)

    def test_failed_peer_spawn_releases_all_reservations(self):
        with patch.object(benchmark, 'Relay', self.relay_type()), \
                patch.object(benchmark.subprocess, 'Popen', side_effect=RuntimeError('injected spawn failure')):
            with self.assertRaisesRegex(RuntimeError, 'injected spawn failure'):
                self.trial()
        for port in self.ports.values():
            self.assert_free(port)


if __name__ == '__main__':
    unittest.main()
