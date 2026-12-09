# WebSocket-over-H3 quic-go balanced 2x2 matrix (2026-12-09 refresh)

## Method

Current tree at `376e0f74`, aarch64 macOS, Zig 0.16.0 ReleaseFast, Go 1.24.13,
quic-go v0.59.0. The benchmark now pins `OneRttConfig.enable_pmtud = false`
explicitly: the library default is on, and without this pin `apply()` would
replace the benchmark's fixed 1280-byte datagram with the 1472-byte probe
ceiling. The 2026-12-08 reference shape is therefore preserved.

`tools/interop/websocket_h3_quic_go_bench_matrix.sh` ran two repeats of four
rotated pair orders (32 invocations, 8 samples per cell). Every invocation
used 20 warmup and 1000 measured 4-KiB binary-echo round trips on one
persistent connection; the harness checker accepted every sample. The run
completed 32/32 invocations under a host load average around 6.6, so the
absolute numbers carry the usual shared-host variance; the balanced rotation
keeps the pair ordering and effects interpretable.

Binaries: client
`sha256=3af282bbbd9824fbfd507cebf50d7f21bb898ff6bd51dd1de41daa6042a38ea3`,
server
`sha256=49c535a49d7f50a51d172c41b73bef8e27c276bde8c3449a8d491a778079927b`.

## Results, logical MiB/s

| role pair | 2026-12-08 median | 2026-12-09 median | min | max |
| --- | --- | --- | --- | --- |
| netz-client+netz-server | 41.96 | **43.12** | 34.42 | 45.09 |
| netz-client+quic-go-server | 34.87 | 37.85 | 32.19 | 38.55 |
| quic-go-client+netz-server | 34.43 | 39.08 | 34.30 | 39.64 |
| quic-go-client+quic-go-server | 31.08 | 33.99 | 28.79 | 34.72 |

Factorial estimates from the medians:

- client effect (quic-go minus netz), holding the server: -4.05 and -3.86
  MiB/s, so the netz client is ahead by about 3.9-4.0 MiB/s;
- server effect (quic-go minus netz), holding the client: -5.28 and -5.09
  MiB/s, so the netz server is ahead by about 5.1-5.3 MiB/s;
- interaction: +0.19.

The ordering is unchanged from 2026-12-08: netz/netz is first, both netz
client and netz server lead their cross pairs, and quic-go/quic-go is last.
The 2026-12-08 matrix remains the reference; this refresh confirms the
current tree did not regress the WebSocket-over-H3 path and that the
benchmark shape is again the documented 1280-byte one.

## Reproduction

```
export PATH=/tmp/go-h2spec-124/bin:/Users/USER/Temp/luoshu-vlm/bin:$PATH
zig build interop-websocket-h3-quic-go -Doptimize=ReleaseFast -j1
tools/interop/websocket_h3_quic_go_bench_matrix.sh \
  .zig-cache/o/9b2d26af245a68e4e92620bb71b008b2/netz-websocket-h3-quic-go-client \
  .zig-cache/o/f040fa7a1c65da55b17a13445d5e2a25/netz-websocket-h3-quic-go-server \
  <out-dir> 2 20 1000 4096
```

The harness requires Python 3.10 or newer for its checker; this host's
`/Users/USER/Temp/luoshu-vlm/bin/python3` is 3.12.15.

## Source hashes

- `tools/interop/websocket_h3_quic_go_bench.zig`:
  `effb2d9d2b169ee24dfe934ad83e32e2187c6ab154cf11b696d893db93c15f81`
- `tools/interop/websocket_h3_quic_go_bench_matrix.sh`:
  `0771ad14a65a407aacb1c9fb8720be60ea638c65866e64f0fc318bc79e8a704a`
- `tools/interop/websocket_h3_quic_go.sh`:
  `e1dfc4742301fe0413cefeb7032b1d9c00a18afce7add881189d79ad2bc9413a`

Logs: `matrix.log` and the 32 per-invocation `r<repeat>-rot<rotation>-<pair>.log`
files.
