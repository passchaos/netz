# WebTransport wtransport same-implementation comparison (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `4962532a`. This is a measurement refresh, not a new candidate.

## Method

`tools/interop/webtransport_wtransport.sh --bench --only=<pair>
--mode=stream --warmup=20 --iterations=5 --streams=1
--bytes-per-stream=4194304 --chunk-bytes=16384 --stream-window=1048576
--timeout-ms=30000`, pinned to CPUs 28-30. Three alternating rounds of the
netz-net pair and the wtransport-wtransport pair. Values are per-iteration
`logical_MiB_s`.

## Results

| round | netz-net | wtransport-wtransport |
| --- | --- | --- |
| 1 | 224.3, 226.5, 227.0, 226.1, 225.4 | 164.3, 161.2, 160.8, 160.5, 163.3 |
| 2 | 224.9, 224.5, 227.5, 225.5, 222.4 | 165.0, 165.2, 169.4, 163.5, 162.9 |
| 3 | 224.7, 224.5, 223.7, 221.7, 226.0 | 168.4, 169.4, 167.6, 164.0, 166.1 |

Every netz sample (221.7-227.5) beats every wtransport sample (160.5-169.4);
the median of medians is 225.8 versus 164.8 MiB/s (+37%).

## Context

The 2026-12-08 record had netz-net at 78.86 ms versus wtransport-wtransport
at 60.57 ms for the same stream shape (netz 27% slower), improving to a 1.123
median ratio after thresholded ACK batching. The Linux matrix work then fixed
the `SentPacketTracker` acknowledged-prefix retention, the packet reserve and
the CONNECT/WebTransport progress pump, and the 2026-12-09 matrix already
measured netz-net at 243.62 MiB/s and ahead of all four pairs. This refresh
confirms the ordering with a same-run alternating comparison at the current
revision, which also carries the recovery-queue ACK retirement, receive
batching and response-buffer growth adoptions.

Absolute values are not comparable across hosts, loads or dates; the
same-run alternating comparison is the evidence.

## Verification

`zig build interop-webtransport-wtransport -Doptimize=ReleaseFast` passed at
this revision: CONNECT admission headers, DATAGRAM size and oversized
rejection, bidirectional and unidirectional streams, reset/stop, and
connection reuse.

## Recheck at `55a4346c` (2026-12-10)

Same method, same host, three alternating rounds at the current HEAD, which
carries the HTTP/3 response-slice, one-chunk body and PMTUD-default
adoptions after `4962532a`:

| round | netz-net | wtransport-wtransport |
| --- | --- | --- |
| 1 | 215.919, 215.758, 215.180, 214.984, 214.003 | 167.809, 168.352, 169.874, 168.194, 171.982 |
| 2 | 215.756, 215.529, 215.039, 215.447, 216.158 | 165.474, 167.601, 165.880, 166.916, 166.930 |
| 3 | 226.223, 227.173, 229.732, 227.179, 226.397 | 153.139, 157.621, 159.362, 160.683, 160.534 |

Every netz sample (214.0-229.7) beats every wtransport sample (153.1-172.0);
the median of medians is about 215.8 versus 166.9 MiB/s (about +29%). The
ordering is unchanged from `4962532a`, so the later HTTP/3 adoptions did not
regress the WebTransport stream path.

## Wire accounting at `0ee9a020` (2026-12-10)

Kernel loopback capture (`tcpdump -i lo -s 96`, UDP only) plus the harness
`--traffic` socket-boundary counters for the same runs. One stream x 4 MiB,
20 warmup + 5 measured rounds (25 rounds, 100 MiB logical), CPUs 28-30.

Kernel capture, IP-layer bytes (UDP length + 28):

| implementation | client-to-server packets / IP bytes | server-to-client packets / IP bytes | total IP bytes |
| --- | --- | --- | --- |
| netz/netz | 95,917 / 110,612,196 | 11,768 / 818,319 | 111,430,515 |
| wtransport/wtransport | 90,394 / 110,655,023 | 29,511 / 1,992,205 | 112,647,228 |

- Client-to-server IP bytes differ by 0.04% (netz slightly fewer), so the
  logical throughput lead is not from moving fewer application bytes.
- netz server feedback is 2.43x fewer IP bytes and 2.5x fewer packets.
- netz total IP bytes are 1.1% fewer; the netz client sends 6.1% more
  packets with smaller payloads.

Socket-boundary counters from the same runs agree within 0.3%: netz client
96,230 datagrams / 108,270,569 payload bytes and server 11,817 / 491,050;
wtransport client 90,394 / 108,123,991 and server 29,511 / 1,165,897. This
closes the capture-backed equal-wire item for the WebTransport stream shape:
both implementations move the same application bytes and the comparison is
made at the kernel interface.

## Conclusion

The WebTransport stream gap against wtransport is closed; netz-net is about
29-37% ahead across the two same-host sessions, moves 1.1% fewer total IP
bytes and 2.43x fewer feedback bytes for the same 100 MiB, and no further
stream-sender optimization is indicated by this comparison.
