# WebSocket-over-H3 quic-go matrix at `111facb7` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
Go 1.24.13. Revision `111facb7`; the netz WebSocket H3 client/server
binaries were built from that tree.

## Method

```
tools/interop/websocket_h3_quic_go_bench_matrix.sh <client> <server> <out> \
  1 20 1000 4096
```

Balanced 2x2 matrix, four rotations, one repeat, 20 warmup and 1000 measured
echo round trips per invocation, 4096-byte payload. The harness pins the
client and server to the first two CPUs of its affinity mask and verifies
the echo. Raw output: [matrix.log](matrix.log).

## Results

4 samples per cell, logical MiB/s:

| role pair | min | median | mean | max |
| --- | --- | --- | --- | --- |
| netz client + netz server | 100.91 | 169.00 | 154.87 | 180.57 |
| netz client + quic-go server | 72.06 | 126.97 | 113.82 | 129.29 |
| quic-go client + netz server | 123.76 | 133.88 | 131.51 | 134.53 |
| quic-go client + quic-go server | 65.17 | 65.59 | 65.81 | 66.90 |

- netz/netz versus quic-go/quic-go: 169.00 versus 65.59 at the median,
  about 2.58x; the slowest netz-net sample (100.91) still beats the fastest
  quic-go/quic-go sample (66.90).
- Client effect against the same netz server: 169.00 versus 133.88 (about
  26.2%). Server effect against the same netz client: 169.00 versus 126.97
  (about 33.1%).

## Conclusion

The Linux WS-H3 ordering from 2026-12-09 (netz-net 2.6x) holds at the
current HEAD after the HTTP/3 response-slice, one-chunk body and
PMTUD-default adoptions: 2.58x at the median, with every netz-net sample
above every quic-go/quic-go sample. No regression.
