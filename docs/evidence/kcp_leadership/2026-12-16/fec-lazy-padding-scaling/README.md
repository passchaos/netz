# FEC lazy-padding: complete stock-Go scaling

Pinned stock kcp-go f7d332cad5a5abc5ded9bc02f89f81803ffff866,
Go 1.27.3, AES-256-GCM, MTU 1280, windows 256, interval 10 ms,
nodelay 1, fast resend 2, immediate ACKs and congestion enabled. FEC is 10+3.
Native retains all parity and its original 5 ms partial-group deadline; Go retains
its stock 500 ms/full-group policy. Native framing is 44/11 versus Go 28/8.

All 384 transfers / 32 paired rows pass independent completion/checksum/resource
qualification. Eight alternating rounds, N1/8/64/256, payload 64/1024, FEC off/on,
one executor, CPUs 7/8. Exact source/binary manifests, every raw log and outlier,
verified process-specific RSS, CPU and completion timing remain in results.json.
Throughput intervals exceed parity in 28/32 rows. Native shared clients use one
UDP endpoint; native isolated and stock-Go clients use one UDP socket per peer.
All servers use one shared listener. Keep the client shapes explicit.

| Payload | FEC | Native shape | Native MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms |
|---|---|---|---:|---:|---:|---|---:|---:|
| 64 | False | native_shared | 5.192 | 3.027 | 1.716 | 1.696-1.729 | 3.314 | 7.035 |
| 64 | False | native_isolated | 4.309 | 3.027 | 1.425 | 1.417-1.430 | 41.991 | 7.035 |
| 64 | True | native_shared | 2.009 | 2.273 | 0.874 | 0.804-0.919 | 8.734 | 11.068 |
| 64 | True | native_isolated | 3.050 | 2.273 | 1.306 | 0.942-1.351 | 40.869 | 11.068 |
| 1024 | False | native_shared | 56.527 | 36.581 | 1.540 | 1.508-1.601 | 4.883 | 9.917 |
| 1024 | False | native_isolated | 49.718 | 36.581 | 1.359 | 1.334-1.387 | 46.521 | 9.917 |
| 1024 | True | native_shared | 22.279 | 29.043 | 0.763 | 0.761-0.777 | 12.828 | 13.855 |
| 1024 | True | native_isolated | 29.863 | 29.043 | 1.024 | 0.980-1.045 | 50.717 | 13.855 |

N256/1024/FEC shared still loses all eight rounds: ratio 0.763,
CI [0.761, 0.777], 22.279 versus 29.043 MiB/s. CPU is 2.207 versus
1.537 seconds; peak process RSS sums are 32666 versus 87446 KiB.
The isolated row reaches 29.863 versus 29.043 MiB/s, paired 1.024,
CI [0.980, 1.045], so parity is not a proven gain. Isolated tails remain higher:
50.717 versus 13.855 ms. N256/64/FEC shared also remains slower,
ratio 0.874, CI [0.804, 0.919]; the isolated throughput interval crosses parity.

The independent full native matrix establishes the initialization improvement's
FEC gains; 4 MiB and refinement-only intervals cross parity. Current CPU profiles
verify both directions and preserve all samples. Full industry-leading service,
protection-policy/rate/lifecycle/security/resource/platform gates remain open.
