# Rounded partial FEC parity with unacknowledged-record guard

## Scope and mechanism

This checkpoint starts at `217b4cd1e` on `kcp-notification-policy`. It reduces
clean partial-group FEC wire without changing KCP/FEC wire framing, negotiated
profiles, authentication, receiver behavior, public APIs or hot-state layouts.

- Clean adaptive partial groups now choose the configured parity ratio by
  nearest integer rather than ceiling:
  `clamp(round(count * parity / data_shards), 1, parity_shards)`. For the 10+3
  profile, 1-4 data shards emit one parity, 5-8 emit two and 9-10 emit three.
  Full groups retain three parity; raw/unqualified/lossy/stale paths retain full
  configured parity.
- Both the deferred clean partial path and the qualified receiver-feedback path
  now require at most one unacknowledged record (`end - prefix <= 1`). A group
  with multiple unacknowledged records keeps full configured parity, preserving
  recovery when a burst drops more than one record in the same group.
- The earlier ceiling and unguarded-qualified paths are preserved as rejected
  attempts with exact patches and binaries under `../fec-parity-rounding/` and
  `../fec-safety-deferral/`.

## Why this target

The preceding encoder-storage checkpoint still had RTT20 echo wire at 10.75
UDP bytes per application byte versus Go 8.905. A packet-kind diagnostic showed
42 parity datagrams per side for 65 data records: clean deferred partial groups
of about four records used ceiling-rounded two parity (50%), and early
high-variance groups emitted full three parity for one record. Nearest rounding
plus the multiple-unacknowledged guard keeps burst recovery while removing
excess parity on clean partial groups.

## Intermediate attempts

- `../fec-parity-rounding`: nearest rounding alone reduced RTT20 echo wire
  (p64 sent ratio `1.1068` `1.097-1.115`, p1024 `1.1612` `1.150-1.203`) but
  burst3 echo p99 regressed (`0.7943` `0.660-0.895` at p64, `0.7224`
  `0.547-0.935` at p1024) because a qualified group with multiple
  unacknowledged records could still use the reduced limit. Exact patch is in
  its manifest; binaries `cc12624d...` / `0c735550...`; native and echo results
  remain under its directory.
- `../fec-safety-deferral`: replacing the startup RTT-variance gate with a
  retention-safety check produced no consistent wire improvement in packet-kind
  diagnostics (p64 client `data_fec` 94 unchanged, server 97 versus 94; p1024
  client 95 versus 98, server 97 versus 98) and was reverted. Exact patch is in
  its manifest; binaries `325a1a05...` / `e6344f0b...`.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  305/305 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 309/309 tests including 4 official
  C interop tests and both optimized peers build (`logs/release-tests.log`).
- Adaptive parity tests cover every partial count 1-10, nearest rounding,
  unqualified/lossy/stale/raw full parity, delivered one-parity retention
  release, and multiple-unacknowledged full parity. Existing deferred/partial
  runtime tests model a single unacknowledged record and retain retry, expiry,
  gap, output-failure and compaction contracts.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-parity-guard-production` SHA256
    `60f98a9024282f563f138029fee50f022420feda58d8a7b8631025be01cac834`
  - `zig-out/bin/netz-kcp-parity-guard-scaling` SHA256
    `796db0c1f44d7264b602136a0ece6ccaa9324f58186c0ce257f6996bb66c763d`
- Baseline peers are the preceding encoder-storage binaries
  `72392835e182e00ad3b59952270f4191abdadbb75973cde8d9435a38accd4653` /
  `420e1659c1bd6d3c85a0fa670e96f1671b5766889045a98ef550a8844f7cd75b`.

## Fixed qualification

All 2,288 primary and followup transfers pass independent checks; every stage
receipt, checker and resource calculation returned zero. The host remained under
unrelated load (load average about 15-23); alternating paired order was
preserved and every crossing, unfavorable and partial record remains.

### Echo and impaired links

- Six-link echo primary (192 transfers / 12 rows): sent bytes 6 wins/0 losses/6
  crossing; p50 and p99 all 12 crossing; elapsed 1 win/2 losses/9 crossing; CPU
  1 win/1 loss/10 crossing; RSS all crossing. RTT20 sent-byte ratios are
  `1.1215` (`1.092-1.141`) at p64 and `1.1633` (`1.158-1.176`) at p1024;
  rate10 wins `1.1180`/`1.1527`; loss1 p1024 wins `1.2115`.
- Sixteen-pair followups (384 transfers total):
  - rtt20/loss1/burst3/rate10 (256 transfers): sent bytes 7 wins/0 losses/1
    crossing; p50, p99, elapsed, CPU and RSS all crossing. RTT20 sent ratios
    `1.1079`/`1.1593`; burst3 `1.0804`/`1.1012` with p99 crossing
    (`1.0211` `0.779-1.311`, `0.8985` `0.751-1.007`); rate10
    `1.1176`/`1.1364`.
  - loopback/reorder5 (128 transfers): primary loopback CPU `0.9874` and
    elapsed `0.9614`, and reorder5 p1024 elapsed `0.9931` did not repeat (all
    crossing); reorder5 p64 p99 followup retains a small cost `0.9773`
    (`0.939-0.999`). Primary burst3 p99 medians remain unfavorable even though
    intervals cross; the round-only attempt's significant burst3 p99 losses do
    not appear with the guard.
- Stock-Go service (208 transfers / 13 rows): CPU 12 wins/0 losses/1 crossing;
  RSS 13/13 wins; p50 6 wins/0 losses/1 crossing; p99 3 wins/0 losses/4
  crossing; throughput 2 wins/1 loss/3 crossing; wire 2 wins/11 losses.
  RTT20 echo wire falls from 10.746 to 9.640 bytes/application byte versus Go
  8.905 (ratio `0.9238` `0.908-0.930`, improved from `0.8287`). Followup
  rtt20/rtt20_loss1/rtt20_burst3 bulk (96 transfers): rtt20 throughput
  `0.9646` (`0.960-0.990`) and burst3 `0.8814` (`0.811-0.989`) remain below Go;
  direct same-driver native baseline/candidate comparison on those conditions
  is `0.9966` (`0.991-1.007`), `1.0167` (`0.909-1.096`) and `1.0188`
  (`0.911-1.051`), all crossing, so the vs-Go medians are not attributed to
  this change. Retained burst3/reorder echo wire gaps (`0.6315`/`0.4977` versus
  Go) and 11/13 service wire losses remain explicit.

### Native scaling (candidate vs encoder-storage baseline)

- Primary 512 transfers / 32 rows: throughput 2 wins/1 loss/29 crossing; p50
  2/1/29; p99 2/1/29; CPU 0/2/30; RSS 1/0/31; wire 1/0/31.
- Significant primary rows and sixteen-pair followups:
  - N1/FEC64 isolated throughput loss `0.9539` (`0.375-0.981`) and N1/FEC1024
    isolated p99 loss `0.8502` (`0.287-0.958`) did not repeat:
    followups `1.0246`/`1.0755`, all throughput/p99/CPU/wire crossing.
  - N8/FEC0 isolated CPU loss `0.9917` (`0.975-0.997`) did not repeat:
    followup `0.9954` (`0.989-1.006`) crossing.
  - N256/FEC0 shared p50 `0.9839` and CPU `0.9851` losses did not repeat:
    followup p50 `0.9840` (`0.961-1.037`), CPU `0.9930` (`0.957-1.034`)
    crossing. Followup N256/FEC0 isolated p1024 p50 retains `0.9643`
    (`0.943-0.995`) and N256/FEC0 isolated p64 RSS is a tiny win `1.0065`
    (`1.001-1.010`); these FEC-off rows do not use the parity path and remain
    recorded as small measurement/layout costs.
- No native FEC wire row has a significant regression; FEC-off wire differences
  are at most 0.01% and no wire format changed.

### Current pinned Go scaling

- All 384 transfers / 32 rows pass independent checks. Throughput 29 wins/3
  crossing/0 losses; p50 32/32 wins; p99 13 wins/19 crossing/0 losses; CPU
  32/32; RSS 32/32; wire 8 wins/24 losses.
- N256/FEC64 shared RSS is 23,476 versus Go 86,442 KiB (`3.6740`), isolated
  46,118 versus 86,442 (`1.8733`); N256/FEC1024 shared is 35,848 versus 87,502
  (`2.4400`), isolated 58,694 versus 87,502 (`1.4907`). Throughput at
  N256/FEC64 shared is `2.3160`, N256/FEC1024 shared `1.9564`.
- Loopback scaling FEC groups are full, so wire rows are unchanged from the
  encoder-storage checkpoint (8 wins/24 losses); the wire improvement is
  concentrated in RTT20 echo/partial-group workloads above.

### Native bulk

- Direct loopback 4 MiB bulk (64 transfers / 4 rows) has every throughput, CPU,
  RSS and wire interval crossing parity; no significant gain or loss is claimed.
- Direct impaired-condition native comparison (128 transfers / 4 conditions)
  has every throughput interval crossing: rtt20 `0.9966` (`0.991-1.007`),
  rtt20_loss1 `1.0167` (`0.909-1.096`), rtt20_burst3 `1.0188` (`0.911-1.051`)
  and rtt20_rate10 `0.9596` (`0.920-1.016`).

## Status

This is a verified wire/parity refinement: clean RTT20 echo wire improves about
10-16% with no significant burst3 p99 regression in the guarded candidate, and
no hot-state or wire-format change. It does not complete the strongest-KCP
objective: N256/FEC1024 RSS remains above the older shared-subscription
baseline, Go wire retains 24/32 losses, burst3/reorder echo wire versus Go
remains about 0.63/0.50, RTT20 echo wire is still 9.64 versus Go 8.91, some
burst3 p99 medians and small FEC-off costs remain unfavorable, and
pacing/adaptation, official ikcp/QUIC production comparisons and all remaining
security/lifecycle/resource/service gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) remain open.
