# HTTP/3 download matrix at `11164430` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
Go 1.24.13. Revision `11164430`; the netz HTTP/3 client/server binaries were
built from that tree. PMTUD is off for this shape, matching the earlier
matrix records.

## Method

```
tools/interop/http3_quic_go_bench_matrix.sh <client> <server> download \
  <out-dir> 1 1 3 4 4194304 1048576 false
```

Balanced 2x2 matrix, four rotations per repeat, one repeat, one warmup and
three measured iterations per invocation, four streams of 4 MiB with a 1-MiB
stream window. The harness pins the client and server to the first two CPUs
of its affinity mask and verifies every stream's bytes and checksum. Raw
output: [matrix-download.log](matrix-download.log).

## Results

12 samples per cell, logical MiB/s:

| role pair | min | median | mean | max |
| --- | --- | --- | --- | --- |
| netz client + netz server | 245.22 | 253.25 | 252.16 | 255.69 |
| netz client + quic-go server | 162.55 | 168.48 | 168.11 | 171.16 |
| quic-go client + netz server | 221.18 | 239.41 | 237.14 | 255.39 |
| quic-go client + quic-go server | 154.30 | 157.67 | 157.68 | 161.01 |

- netz/netz versus quic-go/quic-go: 253.25 versus 157.67 at the median,
  about 1.61x (60.6% ahead).
- Receiver effect against the same netz server: netz/netz 253.25 versus
  quic-go client + netz server 239.41, about 5.8% ahead at the median.
- Sender effect against the same netz client: netz/netz 253.25 versus netz
  client + quic-go server 168.48, about 50% ahead.

## Conclusion

The receiver deficit recorded at the `4117b94` sendmmsg matrix (10-16%
against the quic-go receiver) is reversed at the current HEAD: the netz
receiver is ahead of the quic-go receiver against the same netz server, and
the full netz pair is 60.6% ahead of quic-go/quic-go. ACK decimation is not
indicated by throughput for this shape; the extra netz feedback datagrams
remain a CPU-cost observation, not a measured download gap.
