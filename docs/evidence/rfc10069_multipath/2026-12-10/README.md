# RFC 10069 multipath acceptance — 2026-12-10

Protocol gates: `67a5ea7e`; aggregation A/B: `33646f3a`; Zig 0.16.0. The
macOS host ran the full QUIC root; the Linux host ran the
distinct-loopback-alias gate that macOS cannot bind.

| Gate | Result | Command |
| --- | --- | --- |
| macOS QUIC root | green, 0 failed | `zig build test-quic` |
| Linux alias path gate | 35 passed, alias test OK | `zig build test-quic -Dtest-filter="distinct loopback addresses"` |

The alias test binds 127.0.0.1/2/3 and carries path 1 over a separate local
socket; it is skipped on hosts without the 127.0.0.0/8 loopback range, so the
macOS run reports one skip instead of running it.

## What this revision adds

- Path-0 PATH_ABANDON (RFC 10069 §3.4): the frame travels on another open
  path, the peer-issued CID for the path is retired, receiving it for the only
  open path closes with NO_VIABLE_PATH, PATH_ACK/PATH_STATUS/PATH_CHALLENGE/
  PATH_RESPONSE for abandoned paths are ignored, in-flight packets on an
  abandoned path are acknowledged on another open path, and PTO/loss/ACK
  servicing skips abandoned paths.
- MAX_PATH_ID/PATHS_BLOCKED/PATH_CIDS_BLOCKED: monotonic path-ID ceilings,
  `openPath`/`acceptPath` enforce the correct ceiling, `sendMaxPathId` raises
  the local receive limit, and blocked reports are validated and recorded.
- Per-path anti-amplification (RFC 9000 §8.1): a server may send at most three
  times the bytes received on an unvalidated extra path, and the budget
  extends before automatic PATH_RESPONSE frames are queued.
- Path-bound local endpoints: an extra path can own its local UDP socket, so
  its 4-tuple may differ in both addresses, and extra-path traffic never
  migrates the connection's path-0 send endpoint.
- Batch send timestamps are resolved before tracking (`647c14ff`), and the
  same resolution now covers PTO probes, PMTU fallback probes and
  single-packet tracked sends (`1044e300`), so a null caller timestamp can no
  longer leave PTO without an anchor and livelock a blocking receive.
- A dual-path stream survives a dropped path-1 datagram: PTO retransmits both
  halves, the duplicate is ignored and the path-1 copy fills the gap; a
  second stream delivers its path-1 tail before its path-0 head and still
  reassembles in order (`5542f9e6`). A ciphertext corruption on path 1 is
  rejected as `AuthenticationFailed` without touching receive state, and the
  pending path-1 recovery group is retransmitted there with a fresh packet
  number (`07ddf24e`).
- Abandoning a path migrates its still-unacknowledged retransmittable frames
  to another open path's recovery queue, whose PTO resends them there
  (RFC 10069 §5.6); a lost path-1 STREAM that was never delivered still
  reassembles after `abandonPath(1, ...)` on path 0.
- Per-path wire statistics: `PathStats` reports cumulative packets/bytes sent
  and received per path plus validation/status, congestion, RTT, ECN and PTO
  state (`c6679d18`).
- An opt-in extra-path PATH_ACK coalescing policy was implemented
  (`a52c30d9`) and then rejected: with the corrected batch alternation it
  either ran far ahead or stalled the drain at 30 s in 2 of 6 interleaved
  pairs, so it was reverted. The experiment exposed a real correctness bug
  that is retained: a PATH_ACK whose ECN counts lag the newly acknowledged
  ECT0 packets (RFC 9000 §13.4.2.1 bleaching) used to fail the connection; it
  now falls back to a plain ACK and disables marking on that path
  (`5ec4e141`), with a regression test.

## Loopback aggregation A/B (`bccc3fe4`)

`zig build quic-multipath-bench -Doptimize=ReleaseFast`, 8 MiB per run,
2048-byte chunks, pacing disabled, interleaved mode order. The harness was
fixed first: the partial-send loop is iterative (`bf891ca6`), the duplicate
extra-path PATH_ACK was removed (`84a6dbe6`), and the client drains ACK/PTO
recovery until the server reports every byte (`bccc3fe4`). Earlier numbers in
this record predate those fixes and are superseded.

macOS aarch64, per-packet API (`--batch 1`), 8 rounds: single mean 29.87
MiB/s, dual mean 41.38 MiB/s (ratio 1.386); every dual run (39.85-42.63) beat
every single run (26.22-31.35). Batched API at `49d15d33`, 6 rounds: single
67.18 / dual 70.47 MiB/s (ratio 1.049) at batch 8 and 69.40 / 70.29
(1.013) at batch 16; rounds overlap, so no strict batched win is claimed.
Before `49d15d33`, `sendBatch` drained the whole transfer in its first call,
so batched dual rounds never used path 1 and those earlier batched rows are
invalid.

Linux x86_64 host, 8 MiB per run, corrected at `49d15d33`:

| Mode | single mean MiB/s | dual mean MiB/s | ratio |
| --- | --- | --- | --- |
| batch 1 (8 rounds) | 68.21 | 123.37 | 1.809 |
| batch 8 (6 rounds) | 231.37 | 257.81 | 1.114 |
| batch 16 (6 rounds) | 265.03 | 278.76 | 1.052 |

Per-packet dual won every Linux round (90.77-162.18 versus 62.17-76.90).
UDP GSO lifts the batched absolute ceiling above 250 MiB/s and dual batching
now shows a mean gain, but round-level variance prevents a strict claim.

## Capture-backed per-path accounting (`49d15d33`)

`--alias` binds the server to 127.0.0.1, the client to 127.0.0.2 and path 1
to 127.0.0.3. A loopback tcpdump matched `PathStats` exactly for the
client-to-server direction: dual path 0 4,478,081 bytes and path 1 4,474,025
bytes, single path 0 8,941,464 bytes. The dual server-to-client wire total
199,735 bytes equaled path0 received 99,179 plus path1 received 100,556; the
single run's capture was 31,800 bytes larger than the processed counters
because trailing ACKs stayed queued when the client stopped. Full tables:
`docs/performance_status.md`.

## Host-load flakes observed during full-library runs

The full library suite (`zig build test-lib`) saw unrelated host-load flakes
in gRPC LRS/weighted-target, HTTP/3 batch receive and HTTP/2 deadline tests.
Each passed in isolation on repeated runs, and the gRPC LRS case also
reproduced at the pre-change revision, so none are attributable to these QUIC
changes.

## RFC 10069 normative audit (2026-12-10)

A line-by-line audit of the published RFC against the current source closed
the remaining MUST-level gaps; the full list is in
[the plan's audit section](../../../rfc10069_multipath_plan.md#normative-audit-2026-12-10).
The scoped verification on this host:

| Root | Result | Command |
| --- | --- | --- |
| QUIC | 1206 passed, 26 skipped (1232 total) | `zig build test-quic -j1` |
| HTTP/3 | green after the receive-routing change (1016 total, 4 skipped) | `zig build test-http3 -j1` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport -j1` |
| Linux alias path gate | 35/35 passed at `da53af03` | `zig build test-quic -Dtest-filter="distinct loopback addresses"` |

The audit also fixed a real receive-routing defect: short-header packets
whose destination CID came from PATH_NEW_CONNECTION_ID with a length
different from the initial CID used to fail authentication. The connection
now matches the destination CID against every locally issued CID length.

Remaining SHOULD-level notes: key updates are driven by AEAD confidentiality
limits and acknowledgement thresholds rather than waiting three times the
largest PTO after a confirmed update, and PATH_STATUS retransmission is
generic (an older status may be resent and is rejected by sequence). Neither
changes wire correctness. External RFC 10069 interop remains blocked on the
absence of a public peer.
