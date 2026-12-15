# Original native fast path qualification

All 448 completed transfers and 28 paired rows pass. No failed or slow samples are omitted. The fixed native source includes the complete runtime diff/new files in its manifest; stock kcp-go is pinned at f7d332cad5a5abc5ded9bc02f89f81803ffff866.

Native Linux uses nonblocking UDP only for its own Zio provider and yields after a bounded packet budget. Waits/foreign providers/platforms retain std.Io. Received data is committed before cancellation/yield, and expired receive deadlines leave ready packets queued. Handshake retries always receive encrypted confirmation; a provisional client can recover server restart with fresh acceptance entropy.

Both use AES-256-GCM, UDP MTU 1280, 256-segment windows, immediate ACKs, stream mode, nodelay 1, 10 ms ARQ interval and fast resend 2. Native FEC protects data/window control; ACKs remain authenticated without FEC. Stock kcp-go encodes all ARQ output. Native partial groups seal after 5 ms; kcp-go uses a 500 ms encoding latency policy. Crypto/FEC framing and handshake/key/replay/close semantics differ. CPU/RSS include setup/drain; received Go bytes are inferred. Shared-host load limits absolute capacity claims.

Industry leadership remains open: some bandwidth/delayed cases are slower or their intervals cross parity, and scaling/resource/platform/rate/batching/source-address gates remain.

| Link | Workload | FEC | Congestion | netz | kcp-go | Paired speedup [95% interval] | Wins / 8 |
|---|---|---|---|---:|---:|---|---:|
| loopback | bulk 32768 B | off | off | 166.4463 MiB/s | 83.4068 MiB/s | 1.9840 [1.9675, 2.0674] | 8 |
| loopback | bulk 32768 B | off | on | 169.8033 MiB/s | 119.2521 MiB/s | 1.4235 [1.3758, 1.4362] | 8 |
| loopback | bulk 32768 B | on | off | 136.0958 MiB/s | 74.0997 MiB/s | 1.8544 [1.4163, 1.8900] | 8 |
| loopback | bulk 32768 B | on | on | 137.8792 MiB/s | 98.2735 MiB/s | 1.4050 [1.3195, 1.4635] | 8 |
| loopback | echo 64 B | off | off | 0.0219 ms | 0.0326 ms | 1.4970 [1.4847, 1.5091] | 8 |
| loopback | echo 64 B | off | on | 0.0218 ms | 0.0324 ms | 1.4887 [1.4835, 1.4930] | 8 |
| loopback | echo 64 B | on | off | 0.0226 ms | 0.0350 ms | 1.5494 [1.5345, 1.5550] | 8 |
| loopback | echo 64 B | on | on | 0.0227 ms | 0.0379 ms | 1.6721 [1.6488, 1.6871] | 8 |
| loopback | echo 1024 B | off | off | 0.0234 ms | 0.0394 ms | 1.6826 [1.6640, 1.7053] | 8 |
| loopback | echo 1024 B | off | on | 0.0235 ms | 0.0401 ms | 1.7020 [1.6901, 1.7220] | 8 |
| loopback | echo 1024 B | on | off | 0.0239 ms | 0.0415 ms | 1.7368 [1.7023, 1.7838] | 8 |
| loopback | echo 1024 B | on | on | 0.0238 ms | 0.0454 ms | 1.8989 [1.7664, 1.9301] | 8 |
| rtt20 | bulk 32768 B | off | off | 11.7613 MiB/s | 7.8522 MiB/s | 1.4998 [1.4658, 1.5510] | 8 |
| rtt20 | bulk 32768 B | off | on | 1.0759 MiB/s | 1.1173 MiB/s | 0.9627 [0.9608, 0.9642] | 0 |
| rtt20 | bulk 32768 B | on | off | 11.7287 MiB/s | 7.7907 MiB/s | 1.5080 [1.1371, 1.5453] | 8 |
| rtt20 | bulk 32768 B | on | on | 1.0733 MiB/s | 1.1116 MiB/s | 0.9658 [0.9584, 0.9712] | 0 |
| rtt20 | echo 64 B | off | off | 20.1880 ms | 20.2239 ms | 1.0021 [1.0014, 1.0027] | 7 |
| rtt20 | echo 64 B | off | on | 20.1820 ms | 20.2244 ms | 1.0020 [1.0011, 1.0026] | 7 |
| rtt20 | echo 64 B | on | off | 20.1902 ms | 20.2276 ms | 1.0020 [1.0014, 1.0028] | 8 |
| rtt20 | echo 64 B | on | on | 20.1905 ms | 20.2265 ms | 1.0018 [1.0001, 1.0022] | 7 |
| rtt20_loss1 | bulk 32768 B | off | off | 6.0588 MiB/s | 5.8699 MiB/s | 1.0903 [1.0247, 1.2845] | 7 |
| rtt20_loss1 | bulk 32768 B | off | on | 0.6622 MiB/s | 0.7318 MiB/s | 0.9728 [0.8180, 1.0078] | 2 |
| rtt20_loss1 | bulk 32768 B | on | off | 11.6426 MiB/s | 7.8605 MiB/s | 1.3738 [1.0990, 1.5462] | 7 |
| rtt20_loss1 | bulk 32768 B | on | on | 0.8691 MiB/s | 0.8617 MiB/s | 0.9696 [0.8981, 1.0325] | 3 |
| rtt20_loss1 | echo 64 B | off | off | 20.1801 ms | 20.2046 ms | 1.0012 [0.9990, 1.0041] | 5 |
| rtt20_loss1 | echo 64 B | off | on | 20.2226 ms | 20.2217 ms | 1.0013 [0.9987, 1.0026] | 5 |
| rtt20_loss1 | echo 64 B | on | off | 20.1888 ms | 20.2264 ms | 1.0016 [1.0006, 1.0042] | 8 |
| rtt20_loss1 | echo 64 B | on | on | 20.1941 ms | 20.2235 ms | 1.0012 [1.0000, 1.0028] | 8 |
