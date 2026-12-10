# QUIC handshake recheck at `4d980c5a` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
Go 1.24.13. Revision `4d980c5a` (docs-only commits after `5137a977`; the code
tree is unchanged).

## Method

`GO_BIN=<go-1.24.13>/go zig build bench-quic-handshake-external
-Doptimize=ReleaseFast`. The harness runs five samples of 10 warmup and 100
measured fresh certificate-verified QUIC v1 handshakes per role pair, with a
verified echo after each connect. Raw output: [gate.log](gate.log) (the
100-iteration rows are the measured gate; the shorter rows are the harness
preflight).

## Results

| role pair | p50 ns | p99 ns | conn/s |
| --- | --- | --- | --- |
| netz client + netz server | 262,293 | 386,506 | 3,729.7 |
| quic-go client + netz server | 286,594 | 597,744 | 3,378.7 |
| netz client + quic-go server | 346,165 | 630,272 | 2,782.6 |
| quic-go client + quic-go server | 469,558 | 791,472 | 2,043.2 |

- netz/netz is about 1.79x faster than quic-go/quic-go at p50 and has the
  tightest p99.
- Server effect against the same netz client: 262,293 versus 346,165
  (about 24.2%).
- Client effect against the same netz server: 262,293 versus 286,594
  (about 8.5%).

## Conclusion

The 1.80x Linux handshake lead holds at the HEAD after the path-CID fix; no
handshake regression is indicated.
