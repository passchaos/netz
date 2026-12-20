"""Regression coverage for accepted datagrams at relay teardown."""
import os
import socket
from threading import Event
import unittest

from relay import Relay


class RelayTest(unittest.TestCase):
    def test_close_forwards_an_already_admitted_datagram(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            sender.bind(('127.0.0.1', 0))
            receiver.bind(('127.0.0.1', 0))
            receiver.settimeout(1)
            ports = (sender.getsockname()[1], receiver.getsockname()[1])
            relay = Relay([ports], ['quic'], min(os.sched_getaffinity(0)), delay_ns=80_000_000)
            incoming = Event()
            original = relay.schedule.observe

            def observe(*args):
                original(*args)
                incoming.set()

            relay.schedule.observe = observe
            relay.start()
            try:
                sender.sendto(b'accepted', ('127.0.0.1', relay.port))
                self.assertTrue(incoming.wait(1))
            finally:
                relay.close()

            payload, address = receiver.recvfrom(65535)
            self.assertEqual(payload, b'accepted')
            self.assertEqual(address[1], relay.port)
            self.assertEqual(len(relay.events), 1)
            self.assertGreaterEqual(relay.events[0][5], relay.events[0][4] + relay.delay_ns)


if __name__ == '__main__':
    unittest.main()
