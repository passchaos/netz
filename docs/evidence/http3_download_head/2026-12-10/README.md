# HTTP/3 download matrix at `7c75e152` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
Go 1.24.13. Revision `7c75e152`; the netz HTTP/3 client/server binaries were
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

## Upload matrix

Same command with `upload`, same host and revision. Raw output:
[matrix-upload.log](matrix-upload.log).

| role pair | min | median | mean | max |
| --- | --- | --- | --- | --- |
| netz client + netz server | 215.66 | 230.19 | 227.47 | 240.14 |
| netz client + quic-go server | 202.08 | 226.46 | 227.21 | 247.91 |
| quic-go client + netz server | 167.51 | 169.57 | 169.84 | 174.85 |
| quic-go client + quic-go server | 157.05 | 164.93 | 165.63 | 174.81 |

- netz/netz versus quic-go/quic-go: 230.19 versus 164.93 at the median,
  about 39.6% ahead.
- Sender effect against the same netz server: netz client 230.19 versus
  quic-go client 169.57, about 35.7% ahead; against the same quic-go
  server: 226.46 versus 164.93, about 37.3% ahead.
- Receiver effect against the same sender: netz server 230.19 versus
  quic-go server 226.46 (about 1.6%), and 169.57 versus 164.93 (about
  2.8%).

## PMTUD on (library default)

Same matrices with `pmtud=true`, which is the library default for the netz
endpoints. Raw output: [matrix-pmtud-download.log](matrix-pmtud-download.log)
and [matrix-pmtud-upload.log](matrix-pmtud-upload.log).

Download, 12 samples per cell:

| role pair | min | median | mean | max |
| --- | --- | --- | --- | --- |
| netz client + netz server | 272.03 | 296.14 | 293.03 | 303.98 |
| netz client + quic-go server | 153.39 | 156.79 | 156.25 | 158.10 |
| quic-go client + netz server | 267.59 | 279.75 | 279.15 | 283.24 |
| quic-go client + quic-go server | 138.24 | 151.34 | 149.34 | 152.99 |

- netz/netz versus quic-go/quic-go: 296.14 versus 151.34, about 95.7% ahead.
- Receiver: 296.14 versus 279.75 (about 5.9%); sender: 296.14 versus
  156.79 (about 88.9%).

Upload, 12 samples per cell:

| role pair | min | median | mean | max |
| --- | --- | --- | --- | --- |
| netz client + netz server | 236.12 | 258.58 | 257.41 | 274.90 |
| netz client + quic-go server | 249.67 | 255.92 | 259.26 | 280.62 |
| quic-go client + netz server | 153.82 | 158.24 | 158.54 | 163.63 |
| quic-go client + quic-go server | 94.73 | 154.50 | 142.18 | 160.98 |

- netz/netz versus quic-go/quic-go: 258.58 versus 154.50, about 67.4% ahead.
- Sender: 258.58 versus 158.24 (about 63.4%); 255.92 versus 154.50 (about
  65.6%). Receiver: 258.58 versus 255.92 (about 1.0%); 158.24 versus
  154.50 (about 2.4%).

## Feedback cadence at `7c75e152`

`--socket-traffic` on the netz/netz download (4 streams x 4 MiB, 1 warmup +
3 measured) reports the client sending 7,372 datagrams while receiving
58,449: about one feedback datagram per 7.9 received, consistent with one ACK
per receive batch. This is the CPU-cost trade-off behind the earlier
7,012-versus-2,387 observation; it does not reduce throughput, and the ACK
threshold experiments remain rejected. Reducing it further requires larger
zio receive batches or an ACK coalescing policy with latency analysis, not
another threshold change.

## Capture-backed wire accounting (2026-12-10)

Kernel loopback capture (`tcpdump -i lo -s 96`, UDP only) around the
4-stream 4-MiB download harness (1 warmup + 3 measured, 64 MiB logical per
run), same binaries as the matrix:

| implementation | server-to-client packets / IP bytes | client-to-server packets / IP bytes | total IP bytes |
| --- | --- | --- | --- |
| netz/netz | 59,381 / 72,528,466 | 7,453 / 508,056 | 73,036,522 |
| quic-go/quic-go | 58,264 / 70,587,482 | 13,983 / 887,773 | 71,475,255 |

- netz sends 2.75% more server-to-client data bytes and 2.2% more total IP
  bytes for the same 64 MiB logical payload, so the logical download lead is
  not from moving fewer bytes.
- netz sends 42.8% fewer feedback bytes and 46.7% fewer feedback packets
  (7,453 versus 13,983), consistent with the measured ACK cadence.

Upload (same 64 MiB logical per run):

| implementation | client-to-server packets / IP bytes | server-to-client packets / IP bytes | total IP bytes |
| --- | --- | --- | --- |
| netz/netz | 58,446 / 71,384,689 | 5,473 / 373,950 | 71,758,639 |
| quic-go/quic-go | 58,305 / 70,630,501 | 14,827 / 933,746 | 71,564,247 |

- netz sends 1.07% more client-to-server data bytes and 0.27% more total IP
  bytes, so the logical upload lead is not from moving fewer bytes.
- netz server feedback is 2.50x fewer bytes and 2.71x fewer packets.

## Conclusion

The receiver deficit recorded at the `4117b94` sendmmsg matrix (10-16%
against the quic-go receiver) is reversed at the current HEAD: the netz
receiver is ahead of the quic-go receiver against the same netz server, and
the full netz pair is 60.6% ahead of quic-go/quic-go on download and 39.6%
ahead on upload with PMTUD off; with PMTUD on (the library default) the
leads are 95.7% and 67.4%. ACK decimation is not indicated by throughput for
these shapes; the extra netz feedback datagrams remain a CPU-cost
observation, not a measured gap.
