# Production reconnect, draining-capacity and idle cleanup gates

Expanded production lifecycle coverage now exercises three real authenticated UDP
reconnect paths without changing production code:

- Graceful close leaves the old peer draining while a fresh connection with a
  new instance is admitted under `max_draining = 1`; the old handle rejects
  further writes and both peers coexist before the fresh connection transfers
  bidirectionally.
- With `max_draining = 0`, a new connection is rejected while the old peer is
  draining, then succeeds after the drain timer releases the peer and its timer
  index.
- Idle timeout enters draining, releases peers and timers, and allows a fresh
  connection to transfer data.

## Verification

`debug.log` records Debug `test-kcp` 393/393 (390 prior tests plus 3 new
reconnect/draining/idle lifecycle tests) and the public authenticated FEC echo
example. `release.log` records ReleaseFast 397/397 (393 `test-kcp` plus 4
official C `interop-kcp` tests) and the public echo example. No production
source, wire format, profile or default changed; `layout.log` and
`layout-audit.json` recheck the same byte-identical layouts: Peer 4992, Owner
880, Encoder 184, Context 3584, waiter Node 64 and Registry 48. No performance
claim follows; expanded production lifecycle/platform and all other remaining
gates stay open.

The complete strongest-KCP objective remains active. Remaining gates include
expanded production lifecycle/platform matrix, FEC default-path/adaptation
service qualification, expanded security gates, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead, full unreliable-datagram comparative qualification and
current-platform reference performance qualification in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).
