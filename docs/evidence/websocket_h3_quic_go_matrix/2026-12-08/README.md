# WebSocket-over-H3 quic-go balanced 2x2 matrix

Library revision: `b42347d6` (the harness, fixture and role-pair changes are
in the same commit batch). Host: aarch64 macOS, Zig 0.16.0, ReleaseFast, Go
1.24.13, quic-go v0.59.0.

## Method

The harness accepts `--only=<role pair>`; the Go fixture and the netz client
and server accept a role-pair label, so all four combinations run through the
same checker:

- `netz-client+netz-server`
- `netz-client+quic-go-server`
- `quic-go-client+netz-server`
- `quic-go-client+quic-go-server`

`tools/interop/websocket_h3_quic_go_bench_matrix.sh` runs two repeats of four
rotated orders (32 invocations, 8 samples per cell). Every invocation uses 20
warmup and 1000 measured 4-KiB binary-echo round trips on one persistent
connection, and the harness checker must accept every sample.

## Results, logical MiB/s

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | **41.96** | 27.64 | 45.37 |
| netz-client+quic-go-server | 34.87 | 32.75 | 37.27 |
| quic-go-client+netz-server | 34.43 | 26.46 | 38.08 |
| quic-go-client+quic-go-server | 31.08 | 23.61 | 32.90 |

Factorial estimates from the additive model:

- client effect (quic-go minus netz), holding the server: -7.09 and -3.35
  MiB/s, so the netz client is ahead by 3-7 MiB/s;
- server effect (quic-go minus netz), holding the client: -7.53 and -3.79
  MiB/s, so the netz server is ahead by 4-8 MiB/s;
- interaction: +3.74.

The netz-net pair is first at 41.96 MiB/s against 31.08 for quic-go/quic-go.
The earlier cross-pair-only readings (32.8 versus 35.1 MiB/s, within 1-3%)
could not attribute the difference; the controls show both netz endpoints
ahead.

## Boundary

This is a same-application-shape comparison, not equal-wire: netz disables
GSO/GRO while quic-go uses implementation defaults, and ACK timing,
packetization, cipher exposure, syscall counts, and UDP datagram counts are
not equalized.
