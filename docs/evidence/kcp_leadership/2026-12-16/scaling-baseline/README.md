# KCP connection scaling baseline

Baseline native runtime: `fbac3642c27262bfadd87c64eebb5989f8ef5be0` plus the scaling adapter recorded in the binary manifest. Stock kcp-go: `f7d332cad5a5abc5ded9bc02f89f81803ffff866`, Go 1.27.3. The fixed native binary is `zig-out/bin/netz-kcp-scaling-baseline`.

384 byte-verified trials, 32 paired rows, no failures. Eight alternating rounds; counts 1/8/64/256; payloads 64/1024; FEC off/on; native shared endpoint, native isolated client endpoints, and stock Go. Client/server CPUs 7/8, one executor/GOMAXPROCS per process. Congestion enabled, MTU 1280, windows 256, interval 10 ms, immediate ACK, AES-256-GCM, FEC 10+3. The stock Go client uses isolated UDP sessions; its server shares one listener. Both native shapes share one server endpoint. Native handshake/security and partial-FEC timing differ as recorded in the production comparator.

Throughput measures all requests through the final byte-verified server receipts. Tail latency is request/echo time. CPU includes process startup, close and 500 ms drain. Traffic comes from native counters and stock Go counters (received Go bytes include inferred AEAD overhead). `wait4` RSS is retained as raw evidence but is contaminated by the Python controller's inherited resident high-water mark; do not use those fields to rank memory. Later runs must sample `/proc/<pid>/status` VmHWM after verifying the executable.

| Connections | Payload | FEC | Shared native MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms | Native CPU s | Go CPU s |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|---:|---:|
| 1 | 64 | off | 2.815 | 1.693 | 1.650 | 1.625-1.680 | 0.022 | 0.063 | 0.007 | 0.010 |
| 1 | 64 | on | 2.711 | 1.406 | 1.940 | 1.876-1.976 | 0.031 | 0.089 | 0.008 | 0.011 |
| 1 | 1024 | off | 33.807 | 20.559 | 1.642 | 1.615-1.667 | 0.031 | 0.070 | 0.009 | 0.010 |
| 1 | 1024 | on | 32.198 | 17.487 | 1.848 | 1.811-1.877 | 0.036 | 0.104 | 0.009 | 0.012 |
| 8 | 64 | off | 5.446 | 3.668 | 1.490 | 1.453-1.524 | 0.122 | 0.195 | 0.022 | 0.030 |
| 8 | 64 | on | 4.376 | 2.988 | 1.469 | 1.401-1.573 | 0.188 | 0.333 | 0.027 | 0.036 |
| 8 | 1024 | off | 60.931 | 46.983 | 1.297 | 1.283-1.329 | 0.202 | 0.260 | 0.030 | 0.037 |
| 8 | 1024 | on | 51.744 | 38.156 | 1.354 | 1.347-1.595 | 0.274 | 0.372 | 0.034 | 0.044 |
| 64 | 64 | off | 4.977 | 3.479 | 1.426 | 1.420-1.443 | 0.934 | 1.654 | 0.164 | 0.205 |
| 64 | 64 | on | 2.746 | 2.909 | 0.935 | 0.909-0.954 | 2.144 | 2.231 | 0.289 | 0.256 |
| 64 | 1024 | off | 59.079 | 44.823 | 1.321 | 1.308-1.334 | 1.436 | 2.153 | 0.217 | 0.258 |
| 64 | 1024 | on | 32.024 | 36.618 | 0.876 | 0.865-0.887 | 2.844 | 2.751 | 0.394 | 0.325 |
| 256 | 64 | off | 2.543 | 2.791 | 0.906 | 0.899-0.927 | 6.869 | 8.854 | 1.282 | 0.961 |
| 256 | 64 | on | 0.638 | 2.379 | 0.270 | 0.261-0.282 | 26.278 | 10.792 | 4.890 | 1.190 |
| 256 | 1024 | off | 33.831 | 37.014 | 0.910 | 0.887-0.928 | 8.205 | 10.486 | 1.527 | 1.189 |
| 256 | 1024 | on | 9.449 | 29.869 | 0.316 | 0.311-0.327 | 28.309 | 13.583 | 5.312 | 1.540 |

The N256/1024/FEC shared endpoint is clearly slower: paired ratio 0.316 and CPU 5.31 vs 1.54 s. This is a failing leadership gate, despite favorable smaller-count cases. Isolated-client rows remain in results.json; never mix them with shared-client rows.

A separate byte-verified N256/1024/FEC native profile is retained in `profile/`: `pump.tick` 30.95% client / 27.19% server, `owner.pollAfter` 22.03% / 23.25%, clock 14.48% / 15.69%, memset 4.15% / 6.81%. Samples are 549/558 cycles:u with zero lost samples. These data justify indexed peer timer scheduling before storage changes.

Validation: `python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-16/scaling-baseline/results.json --qualification`. The exact initial runner/checker snapshots are preserved here. These results do not establish industry leadership.
