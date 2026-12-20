# Default-FEC service and loss adaptation qualification

This test-only checkpoint expands FEC default-path service and loss-adaptation
qualification without changing production KCP code, wire formats, defaults or
hot layouts.

## New real-UDP coverage

`src/kcp/runtime/protection/service_test.zig` drives a real authenticated UDP
pair with negotiated default FEC 10+3, stream mode, immediate ACK and an
encoder-output observer that counts emitted systematic data and parity shards:

- Warmup 512 KiB echo transfers repeat (at most four times) until clean-link
  qualification is active (`partial.clean >= 32`, a fresh zero/single-gap
  receiver report and `remote_gap < 2`).
- A measured 512 KiB clean echo transfer emits more than 80 data shards with
  `parity * 4 <= data`, verifying clean-link parity reduction on the real
  service path rather than only in encoder state fixtures.
- A socket hook then drops the first four consecutive client records during an
  8 KiB echo transfer. The transfer still completes byte-identically through
  ARQ retransmission, retransmission counters increase, and adaptive clean
  parity is no longer eligible after retransmission invalidation.
- A following exact 10-shard group (10 MSS payload) emits exactly 3 parity
  shards, verifying that full configured parity is restored for subsequent
  service data after loss recovery.

Congestion control is disabled in this focused fixture so one 10-shard group is
flushed synchronously and parity accounting is deterministic; congestion and
pacing interactions remain covered by the production, scaling and QUIC
matrices.

## Verification

`logs/debug.log` records Debug `test-kcp` 407/407 (406 prior tests plus this
new real-UDP FEC service test) and the public authenticated FEC echo example.
`logs/release.log` records ReleaseFast 411/411 (407 `test-kcp` plus 4 official C
`interop-kcp` tests) and the public echo example. The new test also passed
three consecutive Debug runs before final capture. No production source
changed relative to the ACK-batching checkpoint; `layout.log` and
`layout-audit.json` recheck the same byte-identical hot layouts: Peer 4992,
Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry 48. No
wire/profile/default change or performance claim follows.

The complete strongest-KCP objective remains active. Remaining gates include
QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail, FEC
default-path service/loss matrix expansion, expanded security,
lifecycle/platform and current-platform reference qualification in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `ecdccdf306` was pulled (already up to date), reverified
after pull with Debug 407/407 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 411/411 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
