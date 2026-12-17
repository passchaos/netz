# Lazy FEC encoder shard storage

## Scope and mechanism

This checkpoint starts at `6341c8402` on `kcp-notification-policy`. It removes
the fixed full-payload encoder allocation for negotiated FEC connections without
changing KCP wire framing, FEC framing, negotiated profiles, authentication,
receiver behavior or any public API.

- `fec.Encoder` previously allocated `codec.total() * (max_payload + 2)` bytes at
  construction (13 × 1,227 = 15,951 bytes for the 10+3 profile), even when the
  observed shards were 64-byte or 1024-byte echo records.
- Encoder storage now grows lazily to the largest shard observed on that
  encoder. The first shard allocates only its own observed length class; a later
  larger shard reallocates and copies the existing group shards before replacing
  the buffer. Existing data shard lengths are preserved for padding at parity
  preparation.
- The allocation remains bounded by the configured `max_payload + 2`; MSS-sized
  bulk streams still reach the original 15,951-byte capacity. Small payloads
  retain their smaller capacity for the connection lifetime, and the
  `Encoder` hot-state layout is unchanged (`Encoder=176`, all member offsets
  identical to baseline).
- `parity.prepare` derives the active shard stride from the allocated storage
  length rather than the configured maximum, so parity coding and zero padding
  use the same equal-length views.

## Why this target

The preceding deferred partial-FEC checkpoint compacted receiver groups but
still retained the full configured encoder matrix per FEC connection. That left
a retained N256/FEC1024 RSS cost (candidate/baseline `0.894` shared and `0.944`
isolated) and left N256/FEC64 with unnecessary per-connection storage. For the
64-byte profile the old encoder allocated 15,951 bytes while observed shards
were about 90 bytes; for 1024-byte echo they were about 1,050 bytes.

## Intermediate attempts

- `../fec-group-allocation`: receiver `ensureCapacity` was changed to reserve
  the complete group from the first data shard. This increased RSS on the
  deferred partial-group workload (N256/FEC1024 shared 36,786 → 38,368 KiB,
  isolated 59,514 → 60,958 KiB) because partial groups dominate and never need
  parity capacity; reverted. Exact source patch is in its manifest
  (`runtime_patch`); binaries `ac6487f4...` / `d754fa13...`.
- `../fec-group-storage`: receiver shards were changed to individually owned
  allocations. It reduced N256/FEC1024 RSS about 3% (16-pair shared 36,788 →
  35,476 KiB) but isolated 64-byte throughput followup crossed at `0.9694`
  (`0.946–1.000`) with CPU median `0.7734 → 0.7980` s; not adopted alone.
  Exact patch is in its manifest; binaries `db99a4a1...` / `ad29b12a...`.
- `../fec-storage-compact`: receiver per-shard storage plus the lazy encoder
  storage. N256/FEC1024 RSS improved further (shared 36,782 → 34,584 KiB), but
  primary N256/FEC1024 shared throughput lost at `0.9673` (`0.928–0.999`) and
  followup tails were unfavorable; not adopted. Exact patch is in its manifest;
  binaries `c5133919...` / `017d85c1...`.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  304/304 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 308/308 tests including 4 official
  C interop tests and both optimized peers build (`logs/release-tests.log`).
- New regression verifies lazy storage grows only with observed shard length,
  preserves earlier shorter shards across growth and recovers a dropped shard
  from parity-coded data. Existing allocation-failure, poisoned-storage,
  retry/compaction and multi-profile FEC tests remain green.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-encoder-storage-production` SHA256
    `72392835e182e00ad3b59952270f4191abdadbb75973cde8d9435a38accd4653`
  - `zig-out/bin/netz-kcp-encoder-storage-scaling` SHA256
    `420e1659c1bd6d3c85a0fa670e96f1671b5766889045a98ef550a8844f7cd75b`
- Baseline peers are the deferred partial-FEC binaries
  `3ff068deaf0ad996103a263fa6b0e2348499e09ab8bb99fabfe9a3cc75852204` /
  `4d473afbf798b9363710defd421bbeb57471c90cd1f8442b978c0d93fcead48a`.

## Fixed qualification

All 2,224 primary and followup transfers pass independent checks; every stage
receipt, checker and resource calculation returned zero. The host remained under
unrelated load (load average about 15–23); alternating paired order was
preserved and every crossing, unfavorable and partial record remains.

### Native scaling (candidate vs deferred partial-FEC baseline)

- Primary 512 transfers / 32 rows: throughput 0 wins/1 loss/31 crossing; p99
  1 win/1 loss/30 crossing; CPU 2 wins/1 loss/29 crossing; RSS 11 wins/1
  loss/20 crossing; wire 0 wins/0 losses/32 crossing.
- FEC RSS wins include N256/FEC64 shared `1.3086` (`1.306–1.320`, 30.9 to
  23.5 MiB), isolated `1.1654` (`1.159–1.177`); N256/FEC1024 shared `1.0233`
  (`1.021–1.026`), isolated `1.0171` (`1.002–1.037`); N64/FEC64 shared `1.1556`
  (`1.153–1.163`), isolated `1.0949` (`1.090–1.107`); N64/FEC1024 shared
  `1.0145`; N8/FEC64 isolated `1.0241`; N1/FEC64 shared `1.0027`, isolated
  `1.0038`.
- Adverse primary rows and their sixteen-pair followups:
  - N8/FEC64 shared throughput loss `0.7158` (`0.627–0.990`) did not repeat:
    followup `1.0073` (`0.965–1.045`), RSS `1.0294` (`1.028–1.031`).
  - N64/FEC0 isolated p64 RSS loss `0.9792` (`0.974–0.994`) did not repeat:
    followup `0.9984` (`0.992–1.003`).
  - N1/FEC0 isolated p1024 p99 loss `0.0920` (`0.033–0.915`) did not repeat:
    followup `0.9136` (`0.187–1.086`).
  - N64/FEC0 isolated p1024 CPU loss `0.9787` (`0.971–0.997`) persisted
    slightly in two followups (`0.9870` `0.984–0.997`, `0.9819` `0.972–0.997`)
    with followup throughput `0.9704` (`0.930–0.988`) and p99 `0.7790`
    (`0.652–0.917`) in the second run. This FEC-off row does not allocate an
    encoder; the small CPU/throughput/p99 cost is retained explicitly.
  - N1/FEC0 isolated p1024 followup throughput `0.8291` (`0.600–0.989`) did not
    repeat in the second followup: `1.0404` (`1.005–1.135`); single-connection
    throughput is highly host-load sensitive.
- N256/FEC64 and N256/FEC1024 targeted followup (16 pairs): RSS wins all four
  rows (`1.3091`, `1.1554`, `1.0244`, `1.0140`); throughput, p99, CPU and wire
  intervals all cross parity.

### Current pinned Go scaling

- All 384 transfers / 32 rows pass independent checks. Throughput 31 wins/1
  crossing/0 losses; p50 32/32 wins; p99 25 wins/7 crossing/0 losses; CPU 32/32;
  RSS 32/32; wire 8 wins/24 losses (known native crypto/FEC header and
  authenticated-handshake overhead, unchanged).
- N256/FEC64 shared throughput `2.7389` (`2.240–3.093`), RSS `23,602` versus Go
  `86,272` KiB (`3.6479`); isolated throughput `1.9633`, RSS `46,378` versus
  `86,272` (`1.8531`). N256/FEC1024 shared throughput `1.9289`
  (`1.876–1.961`), RSS `35,940` versus `86,960` (`2.4129`); isolated throughput
  `1.6196`, RSS `58,732` versus `86,960` (`1.4716`).
- Relative to the preceding deferred partial-FEC Go matrix, N256/FEC64 shared
  candidate RSS fell from 31,016 to 23,602 KiB and N256/FEC1024 shared from
  36,760 to 35,940 KiB.

### Echo, stock-Go service, and bulk

- Six-link echo primary (192 transfers / 12 rows): wire all 12 crossing; RSS 4
  wins/0 losses/8 crossing; p50 0/2/10, p99 0/1/11, elapsed 0/1/11, CPU 0/1/11.
  Sixteen-pair followup on rtt20, rtt20-loss1 and rate10 (192 transfers / 6
  rows) does not repeat the primary p99/CPU/p50/elapsed losses; new rate10 p64
  CPU `0.9347` (`0.808–0.992`) is driven by one outlier pair (candidate
  `0.1636` s versus ~`0.03` s); RSS wins rate10 p64 `1.0858` and p1024 `1.0839`.
- Stock-Go service (208 transfers / 13 rows): CPU 13/13 wins, RSS 13/13 wins,
  throughput 1 win/1 loss/4 crossing, wire 2 wins/10 losses/1 crossing. The
  primary burst3 bulk throughput loss `0.9022` (`0.872–0.977`) and followup
  rtt20 bulk `0.9790` (`0.969–0.996`) are versus Go; direct same-driver native
  baseline/candidate comparison gives rtt20 `0.9966` (`0.993–1.003`) and burst3
  `1.0098` (`0.953–1.061`), both crossing, so these deltas are not attributed to
  this change and remain recorded as measured versus Go.
- Ordinary native bulk primary (64 transfers / 4 rows): one primary
  `native_fec_immediate` throughput loss `0.8743` (`0.703–0.930`) did not repeat
  in the sixteen-pair followup (`1.0107` `0.990–1.080`); followup all four
  throughput intervals cross parity, `native_fec_cc` CPU wins at `1.0056`
  (`1.002–1.013`), RSS and wire are unchanged.

## Status

This is a verified memory refinement: FEC encoder RSS falls substantially on
small/medium payload profiles while preserving wire counts, receiver behavior,
hot-state layouts and most throughput/CPU/tail intervals. It does not remove
the remaining N256/FEC1024 RSS cost relative to the older shared-subscription
baseline, the FEC-off isolated N64/FEC1024 CPU/throughput/p99 cost, the Go
throughput/wire gaps or the echo/service/security/lifecycle/resource gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). The strongest-KCP objective
remains active.
