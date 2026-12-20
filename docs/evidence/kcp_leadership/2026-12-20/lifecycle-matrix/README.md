# Multi-peer lifecycle and platform matrix qualification

This test-only checkpoint expands production lifecycle/platform matrix coverage
without changing production KCP code, wire formats, defaults or hot layouts.

## New real-UDP coverage

`src/kcp/runtime/lifecycle_matrix_test.zig`:

- `multi-peer reconnect and draining matrix covers FEC and notification
  policies`: for FEC off/on and both `broadcast` and `per_connection`
  notification policies, four concurrent authenticated connections exchange
  bidirectional data, close gracefully while draining, admit a fresh connection
  during draining, exchange data, close it, and verify all peers, timers,
  pending handshakes and accepted queues are released with five total accepted
  connections.
- `multi-peer idle-timeout cleanup matrix covers FEC and notification
  policies`: for the same FEC/notification matrix, two concurrent connections
  exchange data, idle timeout plus drain timeout release all peers and timers,
  and stale connection handles reject subsequent writes with
  `error.ConnectionClosed`.

`src/kcp/runtime/protection/service_test.zig` additionally suppresses client
feedback-query pings after the injected loss burst so the default-FEC service
loss-adaptation assertion cannot race with a fresh clean report during the
loss phase; the same real-UDP clean reduction, four-record ARQ recovery and
exact full-parity restoration checks remain.

## Verification

`logs/debug.log` records Debug `test-kcp` 414/414 (412 prior tests plus two new
lifecycle matrix tests) and the public authenticated FEC echo example.
`logs/release.log` records ReleaseFast 418/418 (414 `test-kcp` plus 4 official C
`interop-kcp` tests) and the public echo example. No production source changed
relative to the zero-full-parity checkpoint; `layout.log` and
`layout-audit.json` recheck the same byte-identical hot layouts: Peer 4992,
Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry 48. No
wire/profile/default change or performance claim follows.

The complete strongest-KCP objective remains active. Remaining gates include
QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail, broader FEC
service/loss matrix and further expanded lifecycle/platform qualification in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit will be recorded here after the required
commit/pull/reverify/push sequence.

## Publication verification

The checkpoint commit `ec301aa011` was pulled (already up to date), reverified
after pull with Debug 414/414 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 418/418 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
