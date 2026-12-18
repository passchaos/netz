# Negotiated compact authenticated KCP header

## Scope and mechanism

This checkpoint starts at `93cec7dcf` on `kcp-notification-policy`. It adds an
in-band negotiated 17-byte compact authenticated packet header while preserving
the legacy 28-byte header and old/new interoperability. KCP ARQ/FEC framing,
payload sizes, authentication algorithms, receiver behavior and hot-state
layouts are unchanged.

- The compact header encodes one version/kind byte, a 48-bit connection ID, a
  16-bit epoch, a 48-bit packet number and a 16-bit seen epoch (17 bytes + 16
  AEAD tag = 33 bytes, versus legacy 44 bytes). Encoding/decoding uses two
  packed 64-bit stores/loads. Connection IDs are generated as 48-bit values;
  outbound sealing automatically falls back to the legacy header if an
  identifier or packet counter exceeds 48 bits. Key epochs are bounded to
  16 bits (65535 key updates) and report `KeyEpochExhausted` at the limit.
- Capability negotiation uses the existing authenticated `connect_ack`/`pong`
  exchange with no extra packets or round trip. A new client sends the
  `NKCAP` version-2 marker in `connect_ack`; an old server ignores the payload
  and replies with an empty pong, so the client stays on legacy headers. A new
  server sees the marker, switches its outbound format and replies with a
  marker pong; the client switches on receipt. Old clients send an empty
  `connect_ack` and stay on legacy headers in both directions.
- `crypto.Context` keeps the compact-format flag in its existing tail padding;
  `Owner=848`, `Peer=4960`, `Encoder=176`, `Context=3584` and all 73 original
  offsets remain identical. The legacy header decoder and Go vector fixtures
  remain compatible; the independent Go packet generator now also emits three
  compact-header vectors (six vectors total) which match every Zig byte.

## Intermediate attempts and diagnostics

- `../fec-compact-header-u48`: first compact header with explicit 48-bit
  byte-wise access and full staged-packet decode. Wire wins were 32/32 native
  rows and mixed old/new passed 64 transfers, but throughput had 11 losses, CPU
  9 and p50 13; binaries `b9b65c06...` / `429ec6fc...`; preserved.
- `../fec-compact-header-packed-v1`: packed 64-bit header access with the full
  staged-packet decode. Reduced losses but shared p64 throughput/CPU costs
  persisted; binaries `9d8f7763...` / `8bcadc99...`; preserved.
- `diagnostics/control-layout/`: candidate source rebuilt with only the three
  client `connect_ack` marker payloads replaced by empty payloads (control
  binaries `7ab918b9...` / `1d5579ad...`). The control negotiates only legacy
  headers (wire ratio `1.0000`) yet reproduces similar shared p64 and bulk
  CPU/throughput medians versus baseline. The remaining small CPU/throughput/p50
  costs are therefore retained as binary code-layout/codegen effects, not
  compact-header runtime cost; raw control results are preserved.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  309/309 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 313/313 tests including 4 official
  C interop tests and both optimized peers build (`logs/release-tests.log`).
- New regressions cover compact header authentication/replay/key updates across
  all three AEAD suites, legacy fallback for >48-bit identifier/counter, exact
  capability marker/legacy empty `connect_ack`, and negotiated compact outbound
  headers on a connected pair. Go packet vectors include compact headers for all
  suites.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match baseline; `Context` remains 3584 bytes.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-compact-header-production` SHA256
    `6636d23b9a0073b1777743eb7f26130e40cc444cefe91491b8d04583c3d8a4c3`
  - `zig-out/bin/netz-kcp-compact-header-scaling` SHA256
    `0c25f68423b22e7db07806da2c47f5b4d7f18a07b67221bb4f098f8791ab4d05`
- Baseline peers are the parity-guard binaries
  `60f98a9024282f563f138029fee50f022420feda58d8a7b8631025be01cac834` /
  `796db0c1f44d7264b602136a0ece6ccaa9324f58186c0ce257f6996bb66c763d`.

## Fixed qualification

All 2,544 primary and followup transfers pass independent checks; every stage
receipt, checker and resource calculation returned zero. The host remained under
unrelated load (load average about 15-23); alternating paired order was
preserved and every crossing, unfavorable and partial record remains.

### Native scaling (candidate vs parity-guard baseline)

- Primary 512 transfers / 32 rows: wire **32 wins/0 losses/0 crossing**
  (64-byte FEC0 `1.1225`, FEC1 `1.1100`; 1024-byte FEC0 `1.0199`, FEC1
  `1.0177`); throughput 0 wins/4 losses/28 crossing; p50 0/6/26; p99 2/0/30;
  CPU 1/2/29; RSS all 32 crossing.
- Sixteen-pair p64 followup (384 transfers / 12 rows): wire **12/12 wins**
  (`1.1225` FEC0, `1.1095-1.1100` FEC1); p99 all crossing; retained small
  shared-endpoint CPU/throughput/p50 costs: N8/FEC0 shared p50 `0.9665`
  (`0.945-0.984`), CPU `0.9697`; N64/FEC0 shared throughput `0.9742`
  (`0.916-0.988`), p50 `0.9720`, CPU `0.9712`; N256/FEC64 shared throughput
  `0.9684` (`0.881-0.985`), CPU `0.9602`; isolated N64/FEC0 CPU `0.9869`.
  Primary losses (N8/FEC0 shared p50, N64/FEC0 shared p50, N256/FEC64 isolated
  throughput/CPU, etc.) are consistent with the code-layout diagnostic and all
  remain recorded.
- The control-layout diagnostic reproduces the shared-p64 and bulk CPU/throughput
  medians with wire ratio `1.0000`, supporting the layout attribution above.

### Current pinned Go scaling

- All 384 transfers / 32 rows pass independent checks. Throughput 30 wins/2
  crossing/0 losses; p50 32/32; p99 25 wins/7 crossing/0 losses; CPU 32/32;
  RSS 32/32; wire **16 wins/16 losses** (all 16 FEC-on rows now win:
  p64 `1.078-1.105`, p1024 `1.182-1.210`; remaining losses are FEC0 p64
  `0.917-0.920` and FEC0 p1024 `0.9865-0.987`).
- N256/FEC64 shared throughput `2.5041`, RSS `23,480` versus Go `85,978` KiB
  (`3.6593`), wire `1.0892`; isolated throughput `1.9850`, RSS `46,122`
  (`1.8464`), wire `1.0784`. N256/FEC1024 shared throughput `1.8806`, RSS
  `35,902` versus `86,746` (`2.4194`), wire `1.1827`; isolated throughput
  `1.5820`, RSS `58,898` (`1.4721`), wire `1.1842`.

### Echo and impaired links

- Six-link echo primary (192 transfers / 12 rows): sent bytes 8 wins/0 losses/4
  crossing; p99 all 12 crossing; CPU all 12 crossing; RSS 3 wins/0 losses/9
  crossing; p50 1 win/3 losses/8 crossing (loopback p64 `0.9789`, p1024
  `0.9682`, rtt20 p64 `0.9981`); elapsed 1 loss (rtt20 p64 `0.9974`).
- Sixteen-pair echo followup (384 transfers / 12 rows): sent bytes 10 wins/0
  losses/2 crossing (p64 `1.09-1.11`, p1024 `1.014-1.020`); p99 all crossing;
  elapsed all crossing; CPU 1 win/0 losses/11 crossing; RSS 3 wins/0 losses/9
  crossing; retained p50 losses are loopback p64 `0.9796` (`0.972-0.995`),
  loopback p1024 `0.9702` (`0.964-0.983`) and reorder5 p64 `0.9945`
  (`0.988-0.998`); primary rtt20 p64 p50/elapsed losses did not repeat.
- Stock-Go service (208 transfers / 13 rows): CPU 13/13 wins; RSS 13/13 wins;
  p50 4 wins/0 losses/3 crossing; p99 4 wins/0 losses/3 crossing; throughput 2
  wins/1 loss/3 crossing; wire 5 wins/8 losses. RTT20 echo p64 wire is now
  `8.648` versus Go `8.905` bytes/application byte (**win `1.0298`**, previously
  `9.640` loss); loopback echo wire wins `1.1236`/`1.2140`, rate10 echo wire
  win `1.0234`; burst3/loss1/reorder echo wire remain losses `0.6376`/`0.808`/
  `0.5542` (improved from `0.6315`/`0.7217`/`0.4977`). Followup
  rtt20/rtt20_loss1/rtt20_burst3 bulk (96 transfers): rtt20 throughput `0.9960`
  crossing, burst3 `0.8677` (`0.836-0.953`) loss, loss1 `0.9711` crossing;
  direct same-driver native baseline/candidate comparisons on all four impaired
  bulk conditions cross throughput (`1.0018`/`0.9838`/`0.9886`/`1.0304`), so the
  vs-Go bulk gaps are not attributed to this change.

### Native bulk and mixed compatibility

- Direct loopback 4 MiB bulk primary (64 transfers / 4 rows): wire wins all four
  (`1.0148-1.0167`), throughput all crossing, CPU one loss
  (`native_immediate 0.9727`), RSS unchanged.
- Sixteen-pair bulk followup (128 transfers / 4 rows): wire wins all four; CPU
  losses `native_fec_cc 0.9871`, `native_fec_immediate 0.9781`,
  `native_immediate 0.9756`; throughput losses `native_cc 0.9539`,
  `native_immediate 0.9753`; the control-layout diagnostic reproduces similar
  CPU/throughput medians with wire `1.0000`, so these are retained layout/codegen
  costs.
- Actual mixed old/new peers (64 transfers) pass both role assignments and
  payloads on loopback and lossy RTT20 using the parity-guard binary as the old
  peer and the compact candidate as the new peer, with raw receipts and
  manifests verified.

## Status

This is a verified wire-efficiency checkpoint: compact headers cut 64-byte
packet overhead by about 12% and 1024-byte overhead by about 2% on native
scaling, flip all 16 Go FEC-on wire rows to wins, and make RTT20 echo wire
smaller than Go (`8.648` vs `8.905`). It does not complete the strongest-KCP
objective: FEC-off wire remains higher than Go on p64/p1024 (16 Go wire losses),
burst3/loss1/reorder echo wire and service/bulk wire gaps remain, small
shared-endpoint CPU/throughput/p50 and loopback p50 costs are retained as code
layout effects, N256/FEC1024 RSS remains above the older shared-subscription
baseline, and pacing/adaptation, official ikcp/QUIC production comparisons and
all remaining security/lifecycle/resource/service gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) remain open.
