#!/usr/bin/env python3
"""Real UDP verification of rate serialization, bounded drops and seeded reorder."""
import importlib.util
import os
from pathlib import Path
import socket
import time
import unittest
spec=importlib.util.spec_from_file_location('production_run',Path(__file__).with_name('run.py'))
run=importlib.util.module_from_spec(spec);spec.loader.exec_module(run)
class RelayTests(unittest.TestCase):
    def transfer(self,count,size,**options):
        client=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        client.bind(('127.0.0.1',0));server.bind(('127.0.0.1',0));server.settimeout(0.25)
        relay=run.udp.Relay(client.getsockname()[1],server.getsockname()[1],0,0,0,sorted(os.sched_getaffinity(0))[0],**options)
        relay.start();received=[];started=time.monotonic()
        try:
            for index in range(count):client.sendto(index.to_bytes(4,'little')+bytes(size-4),('127.0.0.1',relay.port))
            limit=started+2
            while time.monotonic()<limit:
                try: data,_=server.recvfrom(65535);received.append((int.from_bytes(data[:4],'little'),time.monotonic()))
                except TimeoutError:
                    if relay.counts[0]==count and len(received)+relay.dropped[0]==count:break
            self.assertEqual(count,len(received)+relay.dropped[0]);self.assertEqual(count,relay.counts[0])
            return relay,received
        finally:
            relay.close();client.close();server.close()
    def test_rate_serializes_packets(self):
        relay,received=self.transfer(20,1000,bandwidth=100000,queue_bytes=50000)
        self.assertEqual(0,relay.dropped[0]);self.assertGreater(received[-1][1]-received[0][1],0.15)
        self.assertEqual(list(range(20)),[index for index,_ in received])
    def test_tail_drops_stay_within_queue_budget(self):
        relay,_=self.transfer(30,1000,bandwidth=100000,queue_bytes=2000)
        self.assertGreater(relay.queue_dropped[0],0);self.assertLessEqual(relay.peak_queued,2000)
    def test_burst_loss_and_seeded_reordering(self):
        relay,received=self.transfer(30,16,burst_every=10,burst_length=3,reorder_ms=50)
        expected=[index for index in range(30) if (index+1)%10>=3]
        self.assertEqual(9,relay.burst_dropped[0]);self.assertEqual(expected,sorted(index for index,_ in received))
        self.assertNotEqual(expected,[index for index,_ in received])
if __name__=='__main__':unittest.main()
