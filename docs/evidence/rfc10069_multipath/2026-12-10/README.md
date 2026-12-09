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
  reassembles in order (`5542f9e6`).
- Extra-path PATH_ACKs can be coalesced with
  `local_path_ack_eliciting_threshold` and a per-path delayed-PATH_ACK timer
  (`a52c30d9`); the default remains one PATH_ACK per packet. The policy
  exposed and now covers RFC 9000 §13.4.2.1 ECN bleaching: a PATH_ACK whose
  ECN counts lag the newly acknowledged ECT0 packets disables marking instead
  of failing the connection (`5ec4e141`). Loopback A/B is neutral, so the
  policy stays opt-in.

## Loopback aggregation A/B (`bccc3fe4`)

`zig build quic-multipath-bench -Doptimize=ReleaseFast`, 8 MiB per run,
2048-byte chunks, pacing disabled, interleaved mode order. The harness was
fixed first: the partial-send loop is iterative (`bf891ca6`), the duplicate
extra-path PATH_ACK was removed (`84a6dbe6`), and the client drains ACK/PTO
recovery until the server reports every byte (`bccc3fe4`). Earlier numbers in
this record predate those fixes and are superseded.

macOS aarch64, per-packet API (`--batch 1`), 8 rounds: single mean 29.87
MiB/s, dual mean 41.38 MiB/s (ratio 1.386); every dual run (39.85-42.63) beat
every single run (26.22-31.35). Batched API, 6 rounds: single 66.78, dual
67.27 MiB/s (ratio 1.007), mixed and CPU-bound, so no batched gain is claimed.

Linux x86_64 host, 8 MiB per run, 8 interleaved rounds:

| Mode | single mean MiB/s | dual mean MiB/s | ratio |
| --- | --- | --- | --- |
| batch 1 | 68.21 | 123.37 | 1.809 |
| batch 8 | 271.18 | 252.12 | 0.930 |
| batch 16 | 185.53 | 155.76 | 0.840 |

Per-packet dual won every Linux round (90.77-162.18 versus 62.17-76.90).
UDP GSO lifts the batched absolute ceiling to ~270 MiB/s, but dual-path
batching is neutral-to-worse with large run variance, so no batched
aggregation gain is claimed. Full tables: `docs/performance_status.md`.

## Host-load flakes observed during full-library runs

The full library suite (`zig build test-lib`) saw unrelated host-load flakes
in gRPC LRS/weighted-target, HTTP/3 batch receive and HTTP/2 deadline tests.
Each passed in isolation on repeated runs, and the gRPC LRS case also
reproduced at the pre-change revision, so none are attributable to these QUIC
changes.
