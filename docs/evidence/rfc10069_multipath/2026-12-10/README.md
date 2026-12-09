# RFC 10069 multipath acceptance — 2026-12-10

Base revision: `67a5ea7e`, Zig 0.16.0. The macOS host ran the full QUIC root;
the Linux host ran the distinct-loopback-alias gate that macOS cannot bind.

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

## Host-load flakes observed during full-library runs

The full library suite (`zig build test-lib`) saw unrelated host-load flakes
in gRPC LRS/weighted-target, HTTP/3 batch receive and HTTP/2 deadline tests.
Each passed in isolation on repeated runs, and the gRPC LRS case also
reproduced at the pre-change revision, so none are attributable to these QUIC
changes.
