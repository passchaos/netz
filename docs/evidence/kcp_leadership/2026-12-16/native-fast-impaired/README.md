# Impaired-link native fast path qualification

All 384 completed transfers and 24 paired rows pass. No failed or slow samples are omitted. The fixed native source includes the complete runtime diff/new files in its manifest; stock kcp-go is pinned at f7d332cad5a5abc5ded9bc02f89f81803ffff866.

Native Linux uses nonblocking UDP only for its own Zio provider and yields after a bounded packet budget. Waits/foreign providers/platforms retain std.Io. Received data is committed before cancellation/yield, and expired receive deadlines leave ready packets queued. Handshake retries always receive encrypted confirmation; a provisional client can recover server restart with fresh acceptance entropy.

Both use AES-256-GCM, UDP MTU 1280, 256-segment windows, immediate ACKs, stream mode, nodelay 1, 10 ms ARQ interval and fast resend 2. Native FEC protects data/window control; ACKs remain authenticated without FEC. Stock kcp-go encodes all ARQ output. Native partial groups seal after 5 ms; kcp-go uses a 500 ms encoding latency policy. Crypto/FEC framing and handshake/key/replay/close semantics differ. CPU/RSS include setup/drain; received Go bytes are inferred. Shared-host load limits absolute capacity claims.

The rate condition shares 10 Mbit/s across both directions with an 80 KiB drop-tail queue. Burst loss drops three consecutive packets per 100, with a seeded phase. Reordering adds seeded delays up to 5 ms. Relay bounds, serialization, loss/reorder identities pass real UDP tests. A separate CPU set is used, recorded in results.json.

Industry leadership remains open: some bandwidth/delayed cases are slower or their intervals cross parity, and scaling/resource/platform/rate/batching/source-address gates remain.

| Link | Workload | FEC | Congestion | netz | kcp-go | Paired speedup [95% interval] | Wins / 8 |
|---|---|---|---|---:|---:|---|---:|
| rtt20_burst3 | bulk 32768 B | off | off | 6.0621 MiB/s | 5.6078 MiB/s | 1.0757 [1.0389, 1.2715] | 8 |
| rtt20_burst3 | bulk 32768 B | off | on | 0.6903 MiB/s | 0.7036 MiB/s | 0.9923 [0.9190, 1.0184] | 4 |
| rtt20_burst3 | bulk 32768 B | on | off | 11.7695 MiB/s | 7.5577 MiB/s | 1.4893 [1.0898, 1.5657] | 8 |
| rtt20_burst3 | bulk 32768 B | on | on | 0.8526 MiB/s | 0.8737 MiB/s | 0.9748 [0.8563, 1.0779] | 3 |
| rtt20_burst3 | echo 64 B | off | off | 20.1956 ms | 20.2304 ms | 1.0017 [1.0013, 1.0020] | 8 |
| rtt20_burst3 | echo 64 B | off | on | 20.1848 ms | 20.2174 ms | 1.0015 [1.0008, 1.0026] | 8 |
| rtt20_burst3 | echo 64 B | on | off | 20.1861 ms | 20.2392 ms | 1.0027 [1.0019, 1.0038] | 8 |
| rtt20_burst3 | echo 64 B | on | on | 20.1967 ms | 20.2536 ms | 1.0031 [1.0011, 1.0036] | 8 |
| rtt20_rate10 | bulk 32768 B | off | off | 0.7838 MiB/s | 0.8150 MiB/s | 0.9420 [0.7870, 0.9713] | 0 |
| rtt20_rate10 | bulk 32768 B | off | on | 0.6913 MiB/s | 0.7058 MiB/s | 0.9796 [0.9741, 0.9951] | 1 |
| rtt20_rate10 | bulk 32768 B | on | off | 0.5866 MiB/s | 0.6706 MiB/s | 0.8692 [0.8407, 0.8962] | 0 |
| rtt20_rate10 | bulk 32768 B | on | on | 0.5608 MiB/s | 0.5495 MiB/s | 1.0053 [0.9865, 1.0918] | 4 |
| rtt20_rate10 | echo 64 B | off | off | 20.4990 ms | 20.4837 ms | 0.9993 [0.9989, 0.9996] | 0 |
| rtt20_rate10 | echo 64 B | off | on | 20.5158 ms | 20.4990 ms | 0.9992 [0.9980, 0.9993] | 1 |
| rtt20_rate10 | echo 64 B | on | off | 20.5239 ms | 20.5299 ms | 1.0002 [0.9997, 1.0005] | 5 |
| rtt20_rate10 | echo 64 B | on | on | 20.5176 ms | 20.5299 ms | 1.0004 [1.0000, 1.0011] | 6 |
| rtt20_reorder5 | bulk 32768 B | off | off | 8.9699 MiB/s | 8.6886 MiB/s | 1.0538 [0.9683, 1.1110] | 6 |
| rtt20_reorder5 | bulk 32768 B | off | on | 0.2949 MiB/s | 0.2738 MiB/s | 1.0931 [1.0519, 1.1286] | 7 |
| rtt20_reorder5 | bulk 32768 B | on | off | 8.9634 MiB/s | 8.3332 MiB/s | 1.0753 [1.0132, 1.1713] | 7 |
| rtt20_reorder5 | bulk 32768 B | on | on | 0.3006 MiB/s | 0.2638 MiB/s | 1.1366 [1.0464, 1.2007] | 7 |
| rtt20_reorder5 | echo 64 B | off | off | 25.2374 ms | 25.2705 ms | 0.9987 [0.9973, 1.0154] | 3 |
| rtt20_reorder5 | echo 64 B | off | on | 25.2136 ms | 25.1206 ms | 0.9960 [0.9714, 1.0092] | 4 |
| rtt20_reorder5 | echo 64 B | on | off | 25.1027 ms | 25.2591 ms | 1.0047 [0.9999, 1.0169] | 6 |
| rtt20_reorder5 | echo 64 B | on | on | 25.3566 ms | 25.6414 ms | 1.0123 [0.9984, 1.0269] | 6 |
