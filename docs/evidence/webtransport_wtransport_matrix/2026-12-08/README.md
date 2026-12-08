# WebTransport wtransport balanced 2x2 matrix

Library revision: `4bc3bc3d` (harness, fixture and role-pair changes are in
the same commit batch). Host: aarch64 macOS, Zig 0.16.0, ReleaseFast, Rust
1.99.0, wtransport over quinn/tokio.

## Method

The harness accepts `--only=<role pair>`; the Rust fixture and the netz client
and server accept a role-pair label, so all four combinations run through the
same checker:

- `netz-client+netz-server`
- `netz-client+wtransport-server`
- `wtransport-client+netz-server`
- `wtransport-client+wtransport-server`

`tools/interop/webtransport_wtransport_bench_matrix.sh` runs two repeats of
four rotated orders (32 invocations, 40 samples per cell). Every invocation
uploads one 4-MiB stream over a persistent session with 20 warmup and 5
measured samples, and the harness checker must accept every sample.

## Results, logical MiB/s

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 64.41 | 54.68 | 67.21 |
| netz-client+wtransport-server | 45.78 | 26.94 | 67.82 |
| wtransport-client+netz-server | **75.30** | 60.76 | 77.94 |
| wtransport-client+wtransport-server | 62.74 | 50.08 | 64.31 |

Factorial estimates from the additive model:

- client effect (wtransport minus netz), holding the server: +10.89 and
  +16.96 MiB/s, so the wtransport client sender is ahead by 11-17 MiB/s;
- server effect (wtransport minus netz), holding the client: -18.63 and
  -12.56 MiB/s, so the netz server receiver is ahead by 13-19 MiB/s;
- interaction: +6.07.

The fastest pair is the wtransport client with the netz server (75.30); the
netz-net pair is 64.41 and wtransport/wtransport 62.74. The netz sender trail
matches the HTTP/3 bulk-upload finding (single-threaded send path), while the
netz receiver lead matches the HTTP/3 and WebSocket-over-H3 matrices.

## Fixture notes

- the Rust bench accepts `--role-pair=` and excludes that reporting-only label
  from the fixed control-record equality check;
- the Rust server and client sleep 100 ms after the control-stream FIN so a
  wtransport peer can finish its own close sequence before the endpoint drops
  the connection; without it the wtransport/wtransport arm fails with
  "not connected";
- netz disables GSO/GRO while the Rust peer uses implementation defaults, so
  this is same-application-shape, not equal-wire.

## Datagram ping-pong shape

The same four arms with `--mode=datagram-pingpong` (200 warmup and 5000
measured 32-byte datagram round trips, 8 samples per cell) measured p50
round-trip latency:

| role pair | p50 median (ns) |
| --- | --- |
| netz-client+netz-server | **70272** |
| netz-client+wtransport-server | 74666 |
| wtransport-client+netz-server | 75146 |
| wtransport-client+wtransport-server | 92479 |

Factorial estimates: the wtransport client adds 4.4k-17.3k ns and the
wtransport server adds 4.9k-17.8k ns; the netz-net pair is fastest and beats
wtransport/wtransport by 24%. Raw per-run logs are under `datagram/` and the
distilled records in `matrix-datagram.log`.
