# QUIC handshake recheck at `c3409635` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
Go 1.24.13. Revision `c3409635`.

## Method

`zig build bench-quic-handshake-external -Doptimize=ReleaseFast` with
`GO_BIN` pointing at Go 1.24.13. The harness runs five samples of 10 warmup
and 100 measured fresh certificate-verified QUIC v1 handshakes per role
pair, with a verified echo after each connect. Raw output:
[summary.log](summary.log) (the 100-iteration rows are the measured gate;
the shorter rows are the harness preflight).

## Results

| role pair | p50 ns | p99 ns | conn/s |
| --- | --- | --- | --- |
| netz client + netz server | 259,253 | 384,287 | 3,629 |
| quic-go client + netz server | 285,970 | 628,946 | 3,385 |
| netz client + quic-go server | 354,731 | 562,510 | 2,758 |
| quic-go client + quic-go server | 467,384 | 730,219 | 2,061 |

- netz/netz is about 1.80x faster than quic-go/quic-go at p50 and has the
  tightest p99.
- Server effect against the same netz client: 259,253 versus 354,731
  (about 26.9%). Client effect against the same netz server: 259,253 versus
  285,970 (about 9.3%).

## Conclusion

The earlier 1.88x Linux handshake lead holds at the current HEAD after the
ACK-retirement, response-slice, one-chunk body and PMTUD-default adoptions;
the netz server remains the faster receiver. No regression.
