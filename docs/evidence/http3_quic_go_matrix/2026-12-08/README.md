# HTTP/3 quic-go balanced 2x2 matrix

Library revision: `50a819b9` (the harness and Go fixture changes are in the
same commit batch). Host: aarch64 macOS, Zig 0.16.0, ReleaseFast, Go 1.24.13,
quic-go v0.59.0. The fixture's constrained flow-control windows are used
unchanged: 8 KiB per stream and 24 KiB per connection.

## Method

The harness now accepts `--only=<role pair>` and the Go fixture accepts
`-role-pair=` plus a bounded graceful shutdown, so all four combinations can
run through the same checker:

- `netz-client+netz-server`
- `netz-client+quic-go-server`
- `quic-go-client+netz-server`
- `quic-go-client+quic-go-server`

`tools/interop/http3_quic_go_bench_matrix.sh` runs two repeats of four rotated
orders (32 harness invocations per direction). Every invocation uses one
warmup and three measured samples of four 4-MiB streams on a fresh connection
per sample, and the checker must accept every sample.

## Results, MiB/s

| role pair | download median | download range | upload median | upload range |
| --- | --- | --- | --- | --- |
| netz-client+netz-server | 68.08 | 60.26-70.53 | 64.16 | 43.99-69.36 |
| netz-client+quic-go-server | 69.48 | 55.71-72.88 | 51.98 | 46.00-57.67 |
| quic-go-client+netz-server | 56.67 | 42.98-61.89 | 66.92 | 51.17-70.73 |
| quic-go-client+quic-go-server | 57.33 | 48.44-59.80 | 54.56 | 44.56-56.99 |

Each cell has 24 samples. Factorial estimates from the additive model:

- download client effect (quic-go minus netz): -11.4 and -12.2 MiB/s, so the
  netz receiver is about 12 MiB/s ahead; server effect is within about
  1.4 MiB/s and the interaction is -0.7;
- upload server effect (quic-go minus netz): -12.2 and -12.4 MiB/s, so the
  netz receiver is again about 12 MiB/s ahead; the quic-go sender is about
  2.7 MiB/s ahead, inside the per-arm spread; the interaction is -0.2.

The netz-net pair is first in both directions. The earlier cross-pair-only
readings (59.6 netz sender versus 54.6 quic-go sender; 64.9 netz server sender
versus 35.9 quic-go server sender) are consistent in direction but lacked the
same-implementation controls this matrix adds.

## Profiles

`download-client-profile.txt`: the netz receiver spends 1259 of 1292
main-thread samples parked in `kevent` inside
`receiveManyBytesIntoTimeout`; routing and ACK work is under 2%. The receive
side is waiting on the window/pacing-limited sender, not CPU-bound.

`download-server-profile.txt`: the netz sender spends 62 of 83 tracked
samples in `waitForPacingAvailabilityWithDeadline`; 18 are inside `sendmsg`.
The constrained-window download is pacer-limited.

`upload-client-profile.txt`: the netz sender spends 1508 of 1697 samples
inside `sendmsg`; packet protection and framing are about 3.5%. The upload is
syscall-bound, and the 1-MiB socket-traffic counters agree with quic-go on
datagrams per transfer (1846-1863 versus 1842), so datagram size does not
explain the small sender difference.

These absolute values measure the constrained-window regime. The bulk
single-stream download shape remains the separate 64-MiB measurement
(258.5 MiB/s) in `docs/evidence/http3_client_download_ack/2026-12-08.json`.

## Limitations

`--socket-traffic` is rejected for `quic-go-client+quic-go-server`: the
socket-traffic checker requires a netz transport record. The matrix itself
does not use that mode.
