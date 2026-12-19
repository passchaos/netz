# Runtime configuration and backpressure pressure gates

This test-only checkpoint expands the runtime configuration gate without
changing production KCP code, wire formats, defaults or hot layouts. Core
receive-window growth and stream-mode switching pressure tests live beside the
configuration setters; real authenticated UDP pressure tests live in the
runtime module.

New coverage:

- `src/kcp/configure_test.zig`: after filling the 128-segment receive window and
  an equal contiguous out-of-order buffer, growing the window to 256 and failing
  the `recv` capacity allocation leaves the caller buffer, queued data,
  buffered data and sequence state unchanged; retrying promotes all buffered
  segments and drains without leaks. Stream-mode switching rejects non-empty
  receive buffers and queues and succeeds only after both drain.
- `src/kcp/runtime/configuration_test.zig`: live MTU-within-capacity,
  window shrink/expand, timing, minimum-RTO 100/30 and ACK-policy changes on
  both authenticated UDP peers preserve a partial stream read prefix/remainder,
  subsequent bidirectional delivery, endpoint counters and persisted session
  configuration with FEC off and on. With a one-segment send queue and no rate
  limit, a short write deadline returns the exact committed MSS prefix and a
  concurrent writer completes the remainder byte-identically. Cancellation,
  abort, endpoint shutdown and remote aborted close during the backpressure
  wait all preserve that exact committed prefix.

## Verification

`debug.log` records Debug `test-kcp` 386/386 (381 prior tests plus 5 new
pressure tests) and the public authenticated FEC echo example. `release.log`
records ReleaseFast 390/390 (386 `test-kcp` plus 4 official C `interop-kcp`
tests) and the public echo example. No production source changed relative to
the parser-boundary checkpoint; `layout.log` and `layout-audit.json` recheck the
same byte-identical hot layouts: Peer 4992, Owner 880, Encoder 184, Context
3584, waiter Node 64 and Registry 48. No wire/profile/default change or
performance claim follows.

The complete strongest-KCP objective remains active. Remaining gates include
production lifecycle/platform matrix coverage, FEC default-path/adaptation
service qualification, expanded security gates, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead and current-platform reference performance qualification
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `44485f78b0` was pulled (already up to date),
reverified after pull with Debug 386/386 plus public echo
(`postpull-verify-debug.log`) and ReleaseFast/official-C 390/390 plus public
echo (`postpull-verify-release.log`), rechecked against the unchanged hot
layouts (`postpull-layout.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
