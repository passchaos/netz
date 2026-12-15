# Profiled candidate versus stock kcp-go

All 448 full transfers and 28 paired rows pass. Fixed candidate source hashes, working diff/new files, binary hash and pinned stock kcp-go source are retained in results.json. The earlier baseline and direct native before/after pairs remain separate.

The candidate reduces duplicate strict-clock reads and stream copies, uses AArch64 GF(256) table lookup, shares immutable FEC generators, skips known-zero partial columns and recovers one missing shard without matrices. FEC protects data and window control; pure ACKs remain authenticated and can opt into FEC with fec_protect_acks. Close advertises cumulative receive progress and remains closing after output failure. This differs from stock kcp-go protection of all ARQ datagrams. All configured parity shards still protect data.

This candidate does not achieve industry leadership. Small-message latency and several uncongested cases win, but loopback congestion/FEC throughput remains below kcp-go. Some intervals cross parity. The complete unfavorable matrix is retained, rather than selecting wins.

| Link | Case | FEC | Congestion | netz | kcp-go | Paired speedup [95% interval] | Wins / 8 |
|---|---|---|---|---:|---:|---|---:|
| loopback | bulk 32768 B | off | off | 95.2951 MiB/s | 77.2077 MiB/s | 1.2949 [0.8595, 1.5066] | 5 |
| loopback | bulk 32768 B | off | on | 51.3970 MiB/s | 72.9618 MiB/s | 0.7490 [0.6864, 0.8025] | 1 |
| loopback | bulk 32768 B | on | off | 42.8181 MiB/s | 57.0289 MiB/s | 0.7657 [0.6812, 0.8184] | 0 |
| loopback | bulk 32768 B | on | on | 43.0097 MiB/s | 56.7351 MiB/s | 0.7753 [0.7031, 0.8714] | 0 |
| loopback | echo 64 B | off | off | 0.0292 ms | 0.0330 ms | 1.1334 [1.1137, 1.1411] | 8 |
| loopback | echo 64 B | off | on | 0.0289 ms | 0.0335 ms | 1.1533 [1.1404, 1.3685] | 8 |
| loopback | echo 64 B | on | off | 0.0298 ms | 0.0369 ms | 1.2378 [1.2211, 1.3131] | 8 |
| loopback | echo 64 B | on | on | 0.0298 ms | 0.0415 ms | 1.3991 [1.3114, 1.4888] | 8 |
| loopback | echo 1024 B | off | off | 0.0305 ms | 0.0394 ms | 1.2830 [1.2789, 1.3370] | 8 |
| loopback | echo 1024 B | off | on | 0.0305 ms | 0.0397 ms | 1.2953 [1.2832, 1.3153] | 8 |
| loopback | echo 1024 B | on | off | 0.0312 ms | 0.0429 ms | 1.3791 [1.3521, 1.4036] | 8 |
| loopback | echo 1024 B | on | on | 0.0311 ms | 0.0468 ms | 1.4993 [1.4737, 1.5579] | 8 |
| rtt20 | bulk 32768 B | off | off | 11.7369 MiB/s | 7.5900 MiB/s | 1.5231 [1.4818, 1.5489] | 8 |
| rtt20 | bulk 32768 B | off | on | 1.0747 MiB/s | 1.1099 MiB/s | 0.9708 [0.9654, 0.9846] | 0 |
| rtt20 | bulk 32768 B | on | off | 11.2554 MiB/s | 7.5285 MiB/s | 1.4756 [1.0115, 1.5474] | 7 |
| rtt20 | bulk 32768 B | on | on | 1.0653 MiB/s | 1.1034 MiB/s | 0.9713 [0.9656, 0.9868] | 1 |
| rtt20 | echo 64 B | off | off | 20.3436 ms | 20.3826 ms | 1.0013 [1.0007, 1.0024] | 7 |
| rtt20 | echo 64 B | off | on | 20.2012 ms | 20.2337 ms | 1.0015 [1.0001, 1.0033] | 7 |
| rtt20 | echo 64 B | on | off | 20.1951 ms | 20.2581 ms | 1.0019 [1.0011, 1.0036] | 7 |
| rtt20 | echo 64 B | on | on | 20.2065 ms | 20.2444 ms | 1.0024 [1.0005, 1.0034] | 8 |
| rtt20_loss1 | bulk 32768 B | off | off | 5.4934 MiB/s | 5.9501 MiB/s | 1.0265 [0.7082, 1.0377] | 6 |
| rtt20_loss1 | bulk 32768 B | off | on | 0.6608 MiB/s | 0.7389 MiB/s | 0.9671 [0.8196, 1.0084] | 2 |
| rtt20_loss1 | bulk 32768 B | on | off | 10.8485 MiB/s | 7.6174 MiB/s | 1.4123 [1.1493, 1.5450] | 7 |
| rtt20_loss1 | bulk 32768 B | on | on | 0.8571 MiB/s | 0.8375 MiB/s | 1.0077 [0.8809, 1.2378] | 4 |
| rtt20_loss1 | echo 64 B | off | off | 20.2277 ms | 20.2584 ms | 1.0015 [1.0007, 1.0038] | 8 |
| rtt20_loss1 | echo 64 B | off | on | 20.2239 ms | 20.2289 ms | 1.0004 [0.9998, 1.0010] | 5 |
| rtt20_loss1 | echo 64 B | on | off | 20.1970 ms | 20.2530 ms | 1.0023 [1.0004, 1.0039] | 7 |
| rtt20_loss1 | echo 64 B | on | on | 20.1967 ms | 20.2362 ms | 1.0018 [1.0007, 1.0046] | 8 |

Cipher framing/security and partial FEC semantics differ as documented in production-baseline-v2. CPU/RSS cover process lifetime including setup/drain, and received Go bytes are inferred. Shared-host load limits absolute capacity claims. Next reduce per-datagram runtime work and finish rate control, batching, reply-source preservation, scaling/resource and platform gates.
