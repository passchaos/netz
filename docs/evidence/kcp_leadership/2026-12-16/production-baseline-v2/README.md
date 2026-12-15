# Eight-round production baseline

All 448 completed transfers and 28 paired rows pass the independent checker; no failed or slow attempt is omitted. The earlier launch failure is retained in the separate production-baseline directory.

Native fixed binary source: `562da769c`; stock kcp-go: `f7d332cad5a5abc5ded9bc02f89f81803ffff866`. The native source manifest and both binary hashes are embedded in results.json. Controller CPU is separate from the fixed client/server/relay CPUs.

Both use AES-256-GCM, immediate ACKs, UDP MTU 1280, 256-segment windows, stream mode, 10 ms ARQ interval, nodelay 1 and fast resend 2. FEC is 10+3 when enabled. Loopback bulk is 4 MiB; delayed/lossy bulk is 512 KiB; echo includes warmups and 300 loopback / 60 delayed measured requests. All bytes are verified at both roles, and bulk sender timing ends after the receiver length/checksum receipt.

This baseline does not establish industry leadership. Loopback bulk with congestion enabled is slower than kcp-go; FEC worsens this gap. Several latency/slow-link intervals cross parity. Native small-message latency and some uncongested throughput cases demonstrate gains, but the full goal remains active.

CPU/RSS cover process lifetime including setup and 500 ms drain. Native traffic includes fresh authenticated handshake/replay/key-epoch/close framing; kcp-go uses a static PSK and application close barrier. Native crypto/FEC overhead is 44/11 bytes; kcp-go is 28/8. Native seals partial FEC groups after 5 ms; kcp-go uses a 500 ms maximum interpacket encoding latency and does not emit partial zero-filled groups. These security and FEC semantics differ. Received Go bytes are inferred from authenticated plaintext SNMP plus AEAD overhead. Shared-host load limits absolute-capacity claims.

| Link | Workload | FEC | Congestion | netz median | kcp-go median | Paired speedup, 95% interval | Wins / 8 |
|---|---|---|---|---:|---:|---|---:|
| loopback | bulk 32768 B | off | off | 92.7898 MiB/s | 70.0910 MiB/s | 1.3465 [1.1559, 1.5742] | 7 |
| loopback | bulk 32768 B | off | on | 95.3048 MiB/s | 115.4480 MiB/s | 0.8204 [0.7368, 0.8374] | 0 |
| loopback | bulk 32768 B | on | off | 57.1869 MiB/s | 80.0091 MiB/s | 0.7250 [0.6219, 0.8089] | 0 |
| loopback | bulk 32768 B | on | on | 57.6697 MiB/s | 96.2627 MiB/s | 0.5991 [0.5827, 0.6117] | 0 |
| loopback | echo 64 B | off | off | 0.0295 ms | 0.0331 ms | 1.1263 [1.1095, 1.3895] | 8 |
| loopback | echo 64 B | off | on | 0.0294 ms | 0.0333 ms | 1.1261 [1.1125, 1.1420] | 8 |
| loopback | echo 64 B | on | off | 0.0320 ms | 0.0357 ms | 1.1238 [0.8172, 1.1396] | 6 |
| loopback | echo 64 B | on | on | 0.0322 ms | 0.0384 ms | 1.1958 [1.1697, 1.2052] | 8 |
| loopback | echo 1024 B | off | off | 0.0311 ms | 0.0394 ms | 1.2602 [1.2066, 1.3848] | 7 |
| loopback | echo 1024 B | off | on | 0.0312 ms | 0.0400 ms | 1.2832 [1.2637, 1.3395] | 8 |
| loopback | echo 1024 B | on | off | 0.0340 ms | 0.0434 ms | 1.2691 [1.2539, 1.3124] | 7 |
| loopback | echo 1024 B | on | on | 0.0337 ms | 0.0468 ms | 1.3852 [1.3605, 1.4157] | 8 |
| rtt20 | bulk 32768 B | off | off | 11.7134 MiB/s | 7.5711 MiB/s | 1.5413 [1.4898, 1.5521] | 8 |
| rtt20 | bulk 32768 B | off | on | 1.0777 MiB/s | 1.1167 MiB/s | 0.9652 [0.9600, 0.9663] | 0 |
| rtt20 | bulk 32768 B | on | off | 11.2510 MiB/s | 7.5216 MiB/s | 1.5074 [1.4640, 1.5182] | 8 |
| rtt20 | bulk 32768 B | on | on | 1.0764 MiB/s | 1.1139 MiB/s | 0.9667 [0.9610, 0.9741] | 0 |
| rtt20 | echo 64 B | off | off | 20.2735 ms | 20.2851 ms | 1.0017 [0.9996, 1.0027] | 6 |
| rtt20 | echo 64 B | off | on | 20.1833 ms | 20.2201 ms | 1.0019 [1.0000, 1.0043] | 6 |
| rtt20 | echo 64 B | on | off | 20.2287 ms | 20.3013 ms | 1.0026 [1.0011, 1.0033] | 7 |
| rtt20 | echo 64 B | on | on | 20.2192 ms | 20.2537 ms | 1.0017 [1.0015, 1.0029] | 8 |
| rtt20_loss1 | bulk 32768 B | off | off | 5.9897 MiB/s | 5.8425 MiB/s | 1.0896 [1.0232, 1.1715] | 7 |
| rtt20_loss1 | bulk 32768 B | off | on | 0.6580 MiB/s | 0.7355 MiB/s | 0.9304 [0.8222, 0.9891] | 1 |
| rtt20_loss1 | bulk 32768 B | on | off | 10.3741 MiB/s | 7.5375 MiB/s | 1.3848 [1.1279, 1.5043] | 8 |
| rtt20_loss1 | bulk 32768 B | on | on | 0.9004 MiB/s | 0.8515 MiB/s | 1.0426 [0.9176, 1.1348] | 5 |
| rtt20_loss1 | echo 64 B | off | off | 20.2802 ms | 20.3515 ms | 1.0025 [1.0018, 1.0059] | 7 |
| rtt20_loss1 | echo 64 B | off | on | 20.2991 ms | 20.3154 ms | 1.0025 [1.0011, 1.0041] | 7 |
| rtt20_loss1 | echo 64 B | on | off | 20.2461 ms | 20.2888 ms | 1.0021 [1.0008, 1.0031] | 8 |
| rtt20_loss1 | echo 64 B | on | on | 20.2252 ms | 20.2646 ms | 1.0010 [1.0002, 1.0027] | 7 |

Next profile protocol/runtime and FEC hot paths before changes; preserve these fixed binaries for paired qualification. Native allocation counts, concurrent/idle connection scaling, bandwidth caps, burst loss/reordering, bottleneck contention, full security/lifecycle/platform gates remain open.
