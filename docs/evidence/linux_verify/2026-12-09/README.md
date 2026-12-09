# Linux x86_64 native verification (2026-12-09)

## Method

Source: `main` at `5786dbfa`, cloned from the public repository; pinned sibling
path dependencies (`harnessz`, `kron`, `vail`, `vort`, `webpkiz`, `pbz`,
`regexz`). Host: remote Ubuntu, kernel 6.8.0-151-generic, x86_64, 32 vCPU,
62 GiB RAM, glibc 2.39, Zig 0.16.0. Commands were run in a `$HOME`-relative
workspace; no host address, login name, or credential is recorded here.

```
zig build test-http1 --summary all
zig build test-http2 --summary all
zig build test-http3 --summary all
zig build test-websocket --summary all
zig build test-webtransport --summary all
zig build test-quic --summary all
```

## Results

| root | result |
| --- | --- |
| HTTP/1.1 | 511/511 passed |
| HTTP/2 | 1016/1023 passed, 7 crashed |
| HTTP/3 | 1005/1016 passed, 11 crashed |
| WebSocket | 575/575 passed |
| WebTransport | 806/806 passed |
| QUIC | 1187/1189 passed, 2 skipped |

## Finding and fix

Every HTTP/2 and HTTP/3 crash was in `runtime.concurrent_tests` and aborted
inside `std.Thread.spawn` at `std/Thread.zig:779`, where `pthread_create`
returned `EINVAL` and Zig maps that to `unreachable`. The test binary's
static TLS segment is 1.33 MiB (`readelf -lW`: TLS memsz `0x155760`), larger
than the 1 MiB worker stack requested by the concurrent engine. Minimal
reproductions without that large static TLS spawn 512 nested threads with
1 MiB stacks successfully, and replacing the explicit stack with the
platform default (16 MiB) makes the failing test pass. The HTTP/2 and HTTP/3
engines now default to `std.Thread.SpawnConfig.default_stack_size`.

After the fix on the same host:

| root | result |
| --- | --- |
| HTTP/2 | 1023/1023 passed, exit 0 |
| HTTP/3 | 1016/1016 passed, exit 0 |

All six roots now pass natively on Linux; the earlier 7/11 crashes were the
static-TLS/stack-size interaction, not a protocol wire-behavior difference.
The HTTP/3 (1016/1016), WebTransport (806/806) and QUIC (1190/1192, two
platform skips) roots were re-run green after the sent-packet retirement,
exact packet reserve and receive-batch drain changes; the TCP roots are
unaffected and the full macOS library suite also passes after those changes.
The public package surface gate (`test-package`) passes 28/28 on the same
Linux host.

## Preliminary HTTP/3 upload

```
zig build bench-http3-quic-go -Doptimize=ReleaseFast -j1 -- \
  --netz-only --mode=upload --warmup=2 --iterations=10 \
  --streams=4 --body-bytes=4194304
```

Shape: fresh connection per sample, 4 streams x 4 MiB, standard 1280-byte
steady state, benchmark GSO/GRO disabled. Ten samples measured 195.6-209.1
MiB/s, median 205.8 MiB/s. The same netz-net shape measures 66.66 MiB/s on
macOS aarch64 (standard matrix). This is a cross-platform observation, not a
same-host A/B; it confirms the macOS single-connection sender plateau is the
platform I/O path rather than protocol logic. The host has Go 1.22.2, so a
Linux quic-go 2x2 needs a Go 1.24 toolchain and is the next comparison.

## Linux HTTP/3 2x2

With Go 1.24.13 installed under `$HOME/tools`, the balanced matrix script
ran two repeats of four rotated pair orders (24 samples per cell): warmup 1,
3 measured samples, 4 streams x 4 MiB, 1 MiB stream window, standard
1280-byte shape (PMTUD off).

Upload medians, logical MiB/s:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | **212.00** | 188.62 | 222.34 |
| netz-client+quic-go-server | 122.66 | 85.79 | 234.66 |
| quic-go-client+netz-server | 180.94 | 169.59 | 188.79 |
| quic-go-client+quic-go-server | 169.19 | 148.68 | 175.37 |

Download medians, logical MiB/s:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | **174.08** | 115.15 | 199.82 |
| netz-client+quic-go-server | 145.30 | 138.31 | 157.62 |
| quic-go-client+netz-server | 125.91 | 100.39 | 169.17 |
| quic-go-client+quic-go-server | 149.77 | 142.52 | 159.28 |

The netz-net pair leads both directions. The cross pairs are receiver-limited,
and the upload netz-client/quic-go-server cell is bimodal (85.79-234.66), so
the additive factorial estimate is not stable. These are shared-host
cross-platform observations, not a same-host A/B against the macOS reference;
the roughly 2.5-3x absolute increase over macOS confirms the platform I/O
path dominates the macOS sender gap.

After the sent-packet retirement fix, the same upload matrix (24 samples per
cell) measures 200.22 (192.81-214.27), 189.19 (112.98-246.57), 178.76
(103.00-185.37) and 158.40 (97.94-177.19) logical MiB/s. The quic-go/quic-go
control dropped 6% on this shared host, so the netz-net lead over it stays at
1.26x; the netz client + quic-go server cell rises from 122.66 to 189.19.
With the exact stream packet reserve the upload matrix measures 198.81
(116.38-213.24), 215.90 (160.62-233.48), 171.68 (164.97-186.06) and 156.06
(14.50-172.71): the netz client + quic-go server cell rises to 215.90 while
the quic-go/quic-go control logged a 14.5 MiB/s host outlier. The download
direction is receiver-bound and does not exercise the fixed sender history.

## Linux interop

With Go 1.24.13 under `$HOME/tools`:

- `zig build interop-http3-quic-go -j1` passed (exit 0) in both roles over
  QUIC v1 and v2: bodies/trailers, dropped STOP_SENDING with retransmission
  and a concurrent sibling, redirect pool reuse, and 103/102 informational
  responses.
- `zig build interop-websocket-h3-quic-go -j1` passed (exit 0) with eight
  RFC 9220 transcripts over v1/v2: extended CONNECT, origin, subprotocol,
  masked fragmented text, permessage-deflate, Ping/Pong, bounded close and
  key updates.
- `zig build interop-webtransport-wtransport -j1` passed (exit 0): CONNECT
  admission headers, DATAGRAM with the 1350-byte limit and oversized
  rejection, bidirectional and unidirectional streams, reset 73, STOP 74 and
  session reuse against wtransport/quinn/tokio. The Rust fixture emitted a
  non-fatal cargo cache-cleanup permission warning; the interop assertions
  passed.
- Strict h2spec 2.6.0 (locked source commit, built with Go 1.24.13) passes
  147/147 over h2c, TLS 1.3 and TLS 1.2 (exit 0) against the Linux netz
  h2spec server.
- The three QUIC gates were re-run after the sent-packet retirement, exact
  packet reserve and receive-batch drain changes: HTTP/3 quic-go, RFC 9220
  WebSocket-over-H3 and WebTransport wtransport all exit 0 on the same host
  (QUIC v1/v2, informational responses, extended CONNECT, compression, key
  updates, DATAGRAM, streams, reset/STOP and reuse).
- `zig build interop-quic-quic-go -j1` passed (exit 0) on the Linux host:
  peer close, IP migration across 127.0.0.1/2/3 with two pre-probe
  rejections and validated probes on distinct source ports, migration under
  deterministic loss with probe retries, and NAT rebinding with a source-port
  change. This exercises the migration coverage the macOS host cannot run
  because it lacks the 127.0.0.2/3 aliases.
- `zig build interop-quic-handshake-fault -j1` passed (exit 0): QUIC v1/v2
  handshake recovery after deterministic outbound loss and corruption in
  both roles and directions, with certificate/ALPN validation and peer close.
- `zig build interop-webtransport-wtransport-churn -j1` passed (exit 0) on
  Linux: 128- and 256-stream churn under deterministic reorder and loss with
  mixed FIN/RESET stream outcomes, mapped reset codes, held/dropped fault
  injection, and reverse-direction churn in both client/server roles against
  wtransport/quinn/tokio.
- `zig build interop-webtransport-wtransport-churn-long -j1` passed on Linux:
  three profiles (ceiling 10 runs x 256 streams x 64 KiB; heterogeneous 5
  runs x 17/63/127/191 streams x 32 KiB; large-stream 10 runs x 3/7 streams x
  1 MiB), 200 sessions under loss and reorder in both roles. The verifier
  checks seeded result masks, byte counts, checksums, reset codes, sibling
  survival and peer close.
- The HTTP/3 capture gate passed on Linux with the AF_PACKET capture tool
  (`capture_capability=available`, `capture_source=linux-af-packet`): for the
  4-stream 4-MiB netz-net upload the checker validated the loopback pcap
  against the client/server logs in the capture-backed shape (timing marked
  unusable, as designed); the captured samples reported 210.9-218.0 logical
  MiB/s.
- The Autobahn adapter smoke passes cleartext and TLS (exit 0): eight
  concurrent clients, fragmented control frames, compression with and
  without context takeover, isolated protocol/UTF-8 errors and recovery.

## Linux WebSocket-over-H3 2x2

Balanced 2x2 (2 repeats x 4 rotations, 8 samples per cell; 20 warmup and
1000 4-KiB binary-echo roundtrips, fixed 1280-byte shape):

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | **177.91** | 173.49 | 179.22 |
| netz-client+quic-go-server | 129.15 | 127.27 | 131.09 |
| quic-go-client+netz-server | 137.14 | 126.93 | 139.35 |
| quic-go-client+quic-go-server | 68.49 | 65.64 | 72.26 |

The netz-net pair leads; the same macOS matrix measures 43.12, 37.85, 39.08
and 33.99 logical MiB/s. The Linux platform raises every cell, and the
netz-net lead over quic-go/quic-go grows from 1.27x on macOS to 2.6x. This is
a cross-platform observation, not a same-host A/B. A re-run after the QUIC
sent-packet retirement, exact packet reserve and receive-batch drain
measured 164.63/116.28/131.32/65.71 on a slower host state; the
quic-go/quic-go control also fell 4%, so the netz-net lead is unchanged at
2.5x and the WS-H3 path is not affected by the CONNECT-specific drain.

## Linux QUIC handshake

Fresh certificate-verified QUIC v1 handshakes (X25519, AES-128-GCM, no
resumption, 10 warmup and 100 measured connections, 5 ABBA samples):

| role pair | p50 | p99 | connections/s |
| --- | --- | --- | --- |
| netz-client+netz-server | **276,494 ns** | 365,052 ns | **3,615.7** |
| quic-go-client+netz-server | 313,780 ns | 724,737 ns | 3,074.1 |
| netz-client+quic-go-server | 362,546 ns | 587,555 ns | 2,684.4 |
| quic-go-client+quic-go-server | 519,959 ns | 833,973 ns | 1,844.6 |

The netz-net pair is 1.88x faster than quic-go/quic-go at p50 and has the
tightest p99; the netz server is the faster receiver (313.8 versus 519.9 us
when paired with the quic-go client). The netz-net median handshake sends 3
datagrams/1,332 bytes and receives 2/1,782 bytes with a fresh P-256
certificate verify. Cross-platform observation, not a same-host A/B.

## Linux WebSocket-over-H2

RFC 8441 h2c binary echo (4-KiB payload, 20 warmup and 1000 measured
roundtrips, 1280-byte shape):

| role pair | ns/roundtrip | logical MiB/s |
| --- | --- | --- |
| netz-client+netz-server | **17,040** | 458.48 |
| netz-client+hyper-server | 19,284 | 405.13 |
| hyper-client+netz-server | 17,371 | 449.74 |
| hyper-client+hyper-server | 19,357 | 403.61 |

The netz-net pair leads and is 6.7x faster than the macOS reference
(114.0 us); the netz server is the faster receiver (17.4 versus 19.4 us) and
the netz client matches Hyper when the peer server is Hyper. Cross-platform
observation, not a same-host A/B.

## Linux WebTransport stream 2x2

Balanced 2x2 (2 repeats x 4 rotations, 40 samples per cell; 4 MiB stream,
16-KiB chunks, 1-MiB stream window, PMTUD off). Before the sent-packet fix:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 24.59 | 15.13 | 27.92 |
| netz-client+wtransport-server | **221.67** | 209.05 | 230.71 |
| wtransport-client+netz-server | 197.47 | 190.14 | 212.51 |
| wtransport-client+wtransport-server | 158.16 | 78.56 | 307.95 |

After the fix, same host and shape:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 172.33 | 98.97 | 183.83 |
| netz-client+wtransport-server | **213.10** | 126.04 | 233.87 |
| wtransport-client+netz-server | 209.11 | 193.99 | 216.33 |
| wtransport-client+wtransport-server | 157.63 | 150.38 | 363.04 |

The first Linux run of this matrix measured netz-net at 24.59 (15.13-27.92)
while both endpoints were fast against wtransport peers. The cause was not
ACK cadence or decimation: `SentPacketTracker` kept every sent packet whose
prefix was pinned by a lost packet that the peer never acknowledges again.
The netz server's early loss pattern produced such packets, and from then on
every ACK scanned the complete connection history. The netz client saturated
one core (66% of CPU in the two loss-detection scans), its smoothed RTT
estimate inflated from 84 us to 10.8 ms as delayed ACKs waited behind receive
processing, and pacing collapsed from ~280 MB/s to ~51 MB/s; the per-round
throughput decayed geometrically from ~185 to ~25 MiB/s within one
connection. quinn peers did not leave a stuck lost prefix, which is why only
the netz-net cell decayed.

The fix retires lost and never-in-flight packets together with acknowledged
ones, adds a `first_active_index` scan cursor that skips them, and truncates
retirement at the last acknowledged packet so a trailing lost run stays
available to persistent-congestion detection. New unit tests cover both the
lost-prefix retirement and the retained trailing run. After the fix the same
matrix measures 172.33 (98.97-183.83) for netz-net, 7.0x the old median; the
client's smoothed RTT returns to 0.67 ms, peak live bytes at 25 rounds drop
from 15.85 MB to 6.19 MB, and the cross pairs stay within noise. This is a
cross-platform observation, not a same-host A/B.

After replacing the fixed 128-byte packet reserve with the exact
`streamPacketReserve()`, the same matrix measures:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 180.52 | 169.33 | 192.14 |
| netz-client+wtransport-server | **225.14** | 203.71 | 245.21 |
| wtransport-client+netz-server | 195.51 | 117.12 | 207.88 |
| wtransport-client+wtransport-server | 155.22 | 141.46 | 320.81 |

The sender cells gain +4.7% (netz-net) and +5.7% (netz client) while the
netz server now fills 1122-byte STREAM frames instead of 1042; the netz-net
sender emits 6.3% fewer UDP datagrams for the same 100 MiB (96,520 versus
103,053) and reports 37% fewer losses (307 versus 489). An interleaved
fixed-binary A/B won 21 of 24 runs; the three losses were 1-6% and sat inside
the baseline's high-mode spread (the host also produced uniform 100 MiB/s
and 14.5 MiB/s control runs during these sessions). The
wtransport-client+netz-server cell is receiver-bound: one run measured
117-121 MiB/s uniformly while the other seven measured 192-207, and the
pure-Rust control moved from 157.63 to 155.22, so that cell is host drift,
not the reserve.

The CONNECT/WebTransport progress pump previously returned after every
visited datagram even when the HTTP/3 cursor already held a 16-datagram
socket batch, so WebTransport maintenance (per-stream stats and lifecycle
sweeps) ran once per datagram. Draining the retained batch first moves
maintenance to one call per batch. The same matrix measures:

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 243.62 | 145.01 | 256.71 |
| netz-client+wtransport-server | 232.15 | 225.22 | 249.32 |
| wtransport-client+netz-server | **266.86** | 100.12 | 287.78 |
| wtransport-client+wtransport-server | 154.21 | 82.57 | 185.41 |

The netz server receiver gains 35-36% (netz-net 180.52 to 243.62;
wtransport client + netz server 195.51 to 266.86), and an interleaved
fixed-binary A/B won 6/6 runs at 235-253 MiB/s against 170-178 for the
reserve build. The single 145 and 100 MiB/s minima and the pure-Rust
control's 82.57 minimum are shared-host stalls; the medians and the
per-run A/B are the usable evidence. The netz-net cell now leads all four
pairs, up from 24.59 at the start of the day (9.9x). Unpinning the client
while the server stays on one core raises the same upload to ~350 MiB/s, so
the pinned matrix measures a single-core sender rather than a protocol
ceiling.

Capture-backed wire accounting on the same netz-net shape (25 rounds, 100 MiB
logical): a loopback `tcpdump` counted 96,156 client-to-server datagrams and
108,991,251 UDP-length bytes (108,222,003 payload) plus 11,007
server-to-client datagrams and 544,731 bytes (456,675 payload). The userspace
socket counters reported 96,205/108,269,699 and 11,019/457,379, agreeing
within 0.05%. Total UDP payload is 108.68 MB for 104.86 MB of logical data, a
3.6% framing/ACK overhead, so the measured throughput is not inflated by
hidden retransmissions or ACK amplification.

Long-run stability on the same shape: a 1000-round netz-net upload (4.08 GB
logical) held a 248.3 MiB/s median (startup minimum 132.9, maximum 264.8),
recorded zero packet loss over 3.9M sent packets, ended with a 2.20 MB
congestion window and 533 us smoothed RTT, and returned to zero live bytes
with a 6.70 MB peak. The sent-packet retirement fix therefore removes the
earlier within-connection decay without introducing a long-run leak.
