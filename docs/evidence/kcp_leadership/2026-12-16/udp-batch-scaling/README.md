# UDP batch drain stock kcp-go full scaling matrix

384 byte-verified transfers / 32 paired rows, no failures. Fixed drain-after-wait candidate with FEC 10+3/default 5 ms, one executor and CPUs 7/8. All original connection counts/payloads/FEC profiles and shared/isolated shapes remain. A later single-packet output optimization is qualified separately; fixed source/binary hashes remain unchanged.

| N | Payload | FEC | Native shared MiB/s | Go MiB/s | Paired ratio | 95% interval | Native CPU s | Go CPU s |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|
| 1 | 64 | off | 2.858 | 1.740 | 1.640 | 1.635-1.652 | 0.007 | 0.010 |
| 1 | 64 | on | 2.721 | 1.399 | 1.951 | 1.913-2.665 | 0.008 | 0.011 |
| 1 | 1024 | off | 33.202 | 21.191 | 1.557 | 1.541-1.591 | 0.009 | 0.010 |
| 1 | 1024 | on | 28.568 | 17.856 | 1.603 | 1.566-1.614 | 0.010 | 0.012 |
| 8 | 64 | off | 6.201 | 3.677 | 1.675 | 1.668-1.700 | 0.020 | 0.030 |
| 8 | 64 | on | 5.039 | 3.073 | 1.631 | 1.618-1.656 | 0.024 | 0.037 |
| 8 | 1024 | off | 65.265 | 47.573 | 1.378 | 1.359-1.401 | 0.028 | 0.037 |
| 8 | 1024 | on | 56.644 | 38.455 | 1.484 | 1.448-1.499 | 0.032 | 0.045 |
| 64 | 64 | off | 7.206 | 3.478 | 2.073 | 2.051-2.088 | 0.112 | 0.204 |
| 64 | 64 | on | 5.515 | 2.949 | 1.876 | 1.862-1.884 | 0.146 | 0.252 |
| 64 | 1024 | off | 75.191 | 45.304 | 1.664 | 1.653-1.667 | 0.169 | 0.255 |
| 64 | 1024 | on | 55.719 | 36.994 | 1.508 | 1.503-1.569 | 0.228 | 0.324 |
| 256 | 64 | off | 4.664 | 2.810 | 1.757 | 1.711-1.823 | 0.679 | 0.961 |
| 256 | 64 | on | 1.381 | 2.081 | 0.670 | 0.616-0.680 | 2.248 | 1.321 |
| 256 | 1024 | off | 44.993 | 30.843 | 1.455 | 1.413-1.466 | 1.138 | 1.405 |
| 256 | 1024 | on | 15.946 | 24.584 | 0.647 | 0.620-0.662 | 3.060 | 1.773 |

N64 shared rows win; N256 FEC remains slower (1024-byte ratio 0.647). Native logs include committed output/dispatched receive batch counts and maximum received group 32. High-N FEC still amplifies bytes/packets at the short partial-group deadline. No industry-leading completion claim.

Validation: python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-16/udp-batch-scaling/results.json --qualification
