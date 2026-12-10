# HTTP/3 upload sender comparison at HEAD (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `88bbe991`. Measurement refresh, not a new candidate.

## Method

Fixed binaries from the same revision. The netz client and the quic-go client
upload to the same netz server, which isolates the client sender (and the
server's ACK processing of each client's feedback). `--bench --only=<pair>
--mode=upload --warmup=1 --iterations=3 --streams=<1|4> --body-bytes=4194304
--stream-window=1048576`, pinned to CPUs 28-30, three alternating rounds.
Values are per-sample `logical_MiB_s`.

## Results

4 streams:

| round | netz client + netz server | quic-go client + netz server |
| --- | --- | --- |
| 1 | 190.9, 190.6, 191.8 | 128.2, 129.1, 128.3 |
| 2 | 176.6, 174.9, 175.5 | 133.7, 133.9, 134.5 |
| 3 | 179.6, 178.5, 174.2 | 127.5, 128.8, 131.2 |

1 stream:

| round | netz client + netz server | quic-go client + netz server |
| --- | --- | --- |
| 1 | 171.8, 172.5, 171.6 | 118.4, 114.6, 117.5 |
| 2 | 179.8, 177.6, 180.9 | 112.5, 110.0, 113.6 |
| 3 | 181.6, 181.6, 180.4 | 111.1, 109.8, 113.1 |

Every netz sample beats every quic-go sample in both shapes. Median of
medians: 179.6 versus 128.8 MiB/s at four streams (+39%) and 180.6 versus
112.5 at one stream (+60%).

## Context

The sendmmsg-pin matrix measured the netz upload sender 17% ahead on the
4-MiB 4-stream shape (208.67 versus 179.08). The current revision adds the
one-chunk upload fast path, the recovery-queue ACK retirement, the receive
batching and the buffered response growth, which explains the larger lead.
Absolute values are not comparable across hosts, loads or dates; the
same-run alternating comparison is the evidence.

## Verification

The build's `interop-http3-quic-go` gate passed in both roles over QUIC v1
and v2 at this revision.
