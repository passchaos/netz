# HTTP/3 download receiver profile at `0e4aeb10` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
revision `0e4aeb10`. Workload: netz-client + netz-server HTTP/3 download,
4 streams x 4 MiB, 1 warmup + 100 measured, PMTUD off (benchmark standard).

## Method

`perf record -F 999 -g -p <client pid> -- sleep 5` during the steady state;
4,799 samples. `perf report --stdio --no-children`, top 120 lines:
[perf-report.txt](perf-report.txt).

## Result

| symbol | self |
| --- | --- |
| memcpy | 6.52% |
| http3.runtime.receive.routing.response.routePacket | 4.23% |
| openCurrentShortPacketInPlaceForKeyPhase (decrypt) | 3.05% |
| ev.loop.Loop.poll | 2.81% |
| crypto.aead.ghash.hashBlocks | 2.48% |
| vdso | 2.13% |
| mem.eqlBytes | 1.94% |
| receiveConnectionResponsePacketUntil | 1.81% |
| RecvState.insertTracked | 1.40% |
| Frame.parseHeader | 1.20% |
| applyReceivedFramesForDestinationOrClose | 1.18% |

The memcpy samples split into QPACK response decode (1.6%), stream
reassembly insertion (1.06%), ACK encoding (1.01%) and kernel copies
(1.45%). The routing function is the largest netz-specific self symbol at
4.23%.

## Conclusion

The receiver CPU is spread across AEAD/GHASH, QPACK decode, stream
reassembly, ACK encoding, routing and the zio loop; no single function
dominates. The receiver is already ahead of the quic-go receiver against the
same sender (+5.9% download, +1.6-2.8% upload), so the profile does not
indicate a throughput optimization; further work would be micro-level and
would need its own strict A/B.
