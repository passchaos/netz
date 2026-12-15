# Direct native UDP fast path gains

All 64 byte-verified transfers pass in eight alternating rounds on the same CPUs, with fixed executables and complete source manifests. No failed or slow attempt is omitted.

| Profile | Before MiB/s | After MiB/s | Paired speedup | 95% interval | Wins / 8 |
|---|---:|---:|---:|---|---:|
| native_cc | 51.487 | 86.120 | 1.6867 | [1.6199, 1.7614] | 7 |
| native_fec_cc | 82.257 | 134.999 | 1.6426 | [1.5925, 1.6979] | 8 |
| native_fec_immediate | 42.816 | 73.468 | 1.7225 | [1.5297, 1.7500] | 7 |
| native_immediate | 49.844 | 88.209 | 1.7489 | [1.6324, 1.8426] | 8 |

Every interval exceeds parity; gains are about 1.64-1.75x. Absolute throughput varies with shared-host load, so the direct alternating pairs establish the optimization gain. They do not establish universal industry leadership.
