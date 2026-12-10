# HTTP/3 upload server receiver comparison at HEAD (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `527ce9d2`. Measurement refresh, not a new candidate.

## Method

The same netz client uploads to the netz server and to the quic-go server, so
the comparison isolates the server endpoint pair (receiver plus its ACK
feedback). `--bench --only=<pair> --mode=upload --warmup=1 --iterations=3
--streams=<1|4> --body-bytes=4194304 --stream-window=1048576`, pinned to CPUs
28-30, three alternating rounds. Values are per-sample `logical_MiB_s`.

## Results

4 streams:

| round | netz client + netz server | netz client + quic-go server |
| --- | --- | --- |
| 1 | 186.4, 185.6, 185.9 | 172.6, 169.1, 166.6 |
| 2 | 175.2, 178.7, 184.2 | 177.7, 180.2, 178.4 |
| 3 | 180.9, 179.1, 178.3 | 97.1, 97.8, 96.6* |

1 stream:

| round | netz client + netz server | netz client + quic-go server |
| --- | --- | --- |
| 1 | 182.3, 182.7, 181.2 | 167.8, 165.3, 166.2 |
| 2 | 97.7, 97.2, 97.6* | 176.5, 181.6, 174.1 |
| 3 | 183.3, 182.7, 183.4 | 177.3, 175.1, 173.4 |

`*` shared-host stall blocks near 97 MiB/s; the same cell's other rounds are
in the 166-186 range.

Ignoring the stall blocks, the netz server receiver is ahead: 4-stream high
mode 178.7-185.9 versus 169.1-178.4 MiB/s and 1-stream 182.3-183.3 versus
166.2-176.5. The earlier matrix recorded the quic-go server receiver about
12% ahead (233.13 versus 208.67 on the 4-stream upload); that ordering is
reversed at the current revision.

## Context

The current revision carries the recovery-queue ACK retirement, receive
batching and the buffered response growth. The client sender is identical in
both cells, so the difference is the server's receive/ACK path rather than
the sender. Absolute values are not comparable across hosts, loads or dates.

## Verification

The build's `interop-http3-quic-go` gate passed in both roles over QUIC v1
and v2 at this revision.
