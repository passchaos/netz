# Direct native before/after pairs

All 64 completed transfers verify bytes and receiver completion. Both fixed binaries run on the same CPUs in eight alternating rounds. No failed or slow attempt is omitted. Baseline source is 562da769c; candidate base is 307a69249 with the complete working diff/new files and exact source hashes embedded in its manifest.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired speedup | 95% interval | Wins / 8 |
|---|---:|---:|---:|---|---:|
| native_cc | 51.471 | 52.224 | 1.0156 | [1.0092, 1.0171] | 8 |
| native_fec_cc | 29.981 | 43.627 | 1.4576 | [1.4007, 1.5225] | 8 |
| native_fec_immediate | 29.951 | 43.095 | 1.4360 | [1.4115, 1.5070] | 8 |
| native_immediate | 50.997 | 51.835 | 1.0254 | [1.0124, 1.0701] | 7 |

FEC profiles improve by about 44-46%; unprotected profiles improve about 1.6-2.5%. All intervals exceed parity. Absolute rates changed with shared-host load relative to the earlier baseline; these direct alternating pairs are the evidence for optimization gains. They do not establish an industry ranking.
