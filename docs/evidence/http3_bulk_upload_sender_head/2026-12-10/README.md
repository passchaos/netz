# HTTP/3 bulk upload sender comparison at HEAD (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `f77ad19d`. Measurement refresh, not a new candidate.

## Method

The same netz server receives the upload from the netz client and from the
quic-go client, isolating the client sender (and the server's ACK processing
of each client's feedback). `--bench --only=<pair> --mode=upload --warmup=1
--iterations=2 --streams=4 --body-bytes=67108864 --stream-window=1048576`,
pinned to CPUs 0-2, two alternating rounds. Each sample transfers 256 MiB.
Values are per-sample `logical_MiB_s`.

## Results

| round | netz client + netz server | quic-go client + netz server |
| --- | --- | --- |
| 1 | 239.8, 241.9 | 176.7, 172.4 |
| 2 | 256.3, 247.0 | 181.6, 176.8 |

Every netz sample (239.8-256.3) beats every quic-go sample (172.4-181.6);
the means are 246.3 versus 176.9 MiB/s (+39%).

## Context

The 2026-12-08 matrix recorded the quic-go sender 5.9-8.6 MiB/s ahead on the
64-MiB bulk upload. The current revision adds the one-chunk upload fast path,
the recovery-queue ACK retirement and receive batching, and the ordering is
reversed with a wide margin. The 4-MiB upload comparison at the same
revision also has the netz sender ahead (4-stream +39%, single-stream +60%).

## Verification

The build's `interop-http3-quic-go` gate first hit the QUIC v2
cancellation-recovery timing check under host load (`dials=1 dropped=1
stop_sending=1`); the immediate same-binary rerun passed both versions and
roles.
