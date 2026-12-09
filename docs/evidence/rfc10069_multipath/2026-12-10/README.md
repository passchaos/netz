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

## Loopback aggregation A/B (`33646f3a`)

`zig build quic-multipath-bench -Doptimize=ReleaseFast`, 8 MiB per run,
2048-byte chunks, pacing disabled, interleaved mode order. Per-packet API
(`--batch 1`), 8 rounds: single mean 30.81 MiB/s, dual mean 34.02 MiB/s
(ratio 1.104); every dual run (32.19-34.51) beat every single run
(27.86-31.40). Batched API, 6 rounds per size: batch 4 ratio 0.990, batch 8
ratio 1.003, batch 16 ratio 1.008, with both modes saturating at ~71 MiB/s.
Batching raises absolute throughput but the batched send path is CPU-bound,
so no batched aggregation gain is claimed.

Linux x86_64 host, 32 MiB per run, 6 interleaved rounds at `bf891ca6`
(per-packet dual won every round):

| Mode | single mean MiB/s | dual mean MiB/s | ratio |
| --- | --- | --- | --- |
| batch 1 | 78.51 | 118.49 | 1.509 |
| batch 8 | 269.73 | 243.38 | 0.902 |
| batch 16 | 274.86 | 239.55 | 0.872 |

UDP GSO lifts the batched absolute ceiling to ~270 MiB/s, but dual-path
batching is neutral-to-worse with large run variance, so no batched
aggregation gain is claimed. The benchmark's partial-send path was made
iterative at `bf891ca6` after a 32-MiB batched run exhausted the stack. Full
tables: `docs/performance_status.md`.

## Host-load flakes observed during full-library runs

The full library suite (`zig build test-lib`) saw unrelated host-load flakes
in gRPC LRS/weighted-target, HTTP/3 batch receive and HTTP/2 deadline tests.
Each passed in isolation on repeated runs, and the gRPC LRS case also
reproduced at the pre-change revision, so none are attributable to these QUIC
changes.
