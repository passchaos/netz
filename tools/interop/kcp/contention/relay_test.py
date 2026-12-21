"""Exercise UDP serialization and the teardown drain."""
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

    def test_duplex_reverse_packet_overtakes_pending_forward_packet(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            client.bind(('127.0.0.1', 0))
            server.bind(('127.0.0.1', 0))
            client.settimeout(1)
            server.settimeout(1)
            ports = (client.getsockname()[1], server.getsockname()[1])
            relay = Relay([ports], ['quic'], min(os.sched_getaffinity(0)),
                          bandwidth=10_000, duplex=True)
            forward_arrived = Event()
            original = relay.schedule.observe

            def observe(flow, direction, *args):
                original(flow, direction, *args)
                if direction == 0:
                    forward_arrived.set()

            relay.schedule.observe = observe
            relay.start()
            forward_payload = bytes(4000)
            try:
                client.sendto(forward_payload, ('127.0.0.1', relay.port))
                self.assertTrue(forward_arrived.wait(1))
                server.sendto(b'ack', ('127.0.0.1', relay.port))
                self.assertEqual(client.recv(16), b'ack')
            finally:
                relay.close()

            self.assertEqual(server.recv(4000), forward_payload)
            forward, reverse = relay.events
            self.assertEqual((forward[1], reverse[1]), (0, 1))
            self.assertEqual(forward[4] - forward[3], 400_000_000)
            self.assertEqual(reverse[4] - reverse[3], 300_000)
            self.assertLess(reverse[5], forward[5])


if __name__ == '__main__':
    unittest.main()
