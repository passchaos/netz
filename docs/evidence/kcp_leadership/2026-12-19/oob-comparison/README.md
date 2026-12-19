# Unreliable datagram (OOB) comparative qualification and active-reader batch retention

## Scope

This checkpoint starts from `051e7c0dae` and closes the comparative
unreliable-datagram qualification gate against pinned stock kcp-go
`f7d332cad5a5abc5ded9bc02f89f81803ffff866`. It adds a real authenticated UDP
burst workload, an OOB mode in the pinned Go adapter and an independent paired
checker. During the full matrix it also found and fixed a production receive
staging bug: a stream-side poll could evict an active datagram reader's staged
batch while that reader was between calls. No wire format, negotiated profile,
security construction or default policy changed; hot layouts remain unchanged.

## Workload and configuration

Both peers use FEC 10+3, congestion control enabled, immediate ACK, MTU 1280,
256-segment windows, 10 ms ARQ interval, nodelay 1 and fast resend 2. The
client sends a burst of deterministic numbered OOB payloads; the server accepts
unique indices into a bitmap, validates each payload, counts duplicates and
computes a delivered checksum. After a reliable stream done marker it waits
until all datagrams arrive or a 20 ms quiet window expires, then returns a
reliable receipt carrying magic, count, delivered, duplicates, checksum and
bitmap. The client verifies the receipt and bitmap checksum. READY, done,
receipt and ack are reliable stream records; only the numbered payloads are OOB.

- Native OOB: compact authenticated record with 33-byte overhead, maximum
  payload 1247 bytes at MTU 1280. The native peer uses two executors on the
  server so the reliable done reader and OOB reader overlap. The benchmark
  explicitly configures the bounded datagram queue to 2048 slots / 4 MiB
  (`NETZ_KCP_DATAGRAM_QUEUE`, `NETZ_KCP_DATAGRAM_QUEUE_BYTES`); the production
  defaults remain 32 slots / 64 KiB and their overflow behavior is covered by
  runtime tests.
- Pinned kcp-go OOB: requires FEC, uses the FEC OOB framing with 40-byte wire
  overhead, maximum payload 1240 bytes, sender backlog 2048 and the read-loop
  callback; `GOMAXPROCS=1` is retained.
- Common maximum payload 1240 bytes is tested alongside 64 and 1024 bytes.
- Conditions: loopback, RTT 20 ms, RTT 20 ms with 1% seeded loss, RTT 20 ms
  shared 10 Mbit/s with 80 KiB drop-tail, RTT 20 ms burst3 loss and RTT 20 ms
  reorder5. Loopback bursts use 300 datagrams; impaired bursts use 128. Eight
  alternating pairs run on fixed client/server/relay CPUs with executable-
  verified per-process VmHWM and process CPU sampling.

The Go adapter, OOB native/Go transports and workload are fixed in
`netz-kcp-oob-production` (SHA256
`118d48f2192f195a0367c8b7e72a66f795f0055e9b436c8feabb63397708a119`) and
`kcp-go-oob-peer` (SHA256
`1427813066aa3805f3bc68993d2ed635bff1f385470145ab4a9338c4b3a955ae`).
Their manifests, source hashes and source snapshots are recorded beside the
results.

## Production bug found and fixed

During the first full 8-pair loopback max-payload run, native pair 8
(`payload=1240`, 300 datagrams) delivered only 48/300 despite the server
receiving all 309 UDP datagrams (300 OOB plus reliable control). The bitmap
pattern showed whole-batch loss boundaries, not queue overflow.

`udp/reader_dispatch.process` returned after the first dispatched datagram
event and staged the remaining batch ciphertext. When a concurrent reliable
stream reader owned reception and the active OOB reader was between calls
(`readerState().waiters == 0`), `compact` treated the staged batch as inactive
and evicted it under incoming-traffic pressure. The active reader had
`seen == true` but no registered waiter at that instant.

The fix dispatches every non-blocked staged slot in the same pass into the
bounded owned datagram queues. Only OOB packets blocked by a full application
queue remain as raw staged ciphertext, preserving the existing bounded-queue
semantics and spare-slot guarantee. The new real UDP regression
`active datagram reader preserves a batch across stream polling` in
`src/kcp/runtime/udp/reader_test.zig` reproduces the timeout before the fix and
passes after it. No hot-state field, size or offset changed.

## Verification

- `logs/debug.log`: Debug `test-kcp` 394/394 (393 prior tests plus the new
  regression) and public authenticated FEC echo pass.
- `logs/release.log`: ReleaseFast 398/398 (394 `test-kcp` plus 4 official C
  `interop-kcp` tests), public echo and the optimized native peer build pass.
- `layout.log` and `layout-audit.json` recheck the unchanged hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- `check.log`: independent checker verifies 288 bursts / 18 paired rows, zero
  failed attempts, all 48 loopback bursts delivered with zero duplicates, all
  raw logs, receipts, bitmaps, delivered checksums, FEC policies, native queue
  configuration, resource samples, relay profiles, paired statistics and
  source/binary provenance. Observed relay loss totals 90 datagrams; OOB loss
  appears in 39 `rtt20_loss1`, 48 `rtt20_burst3` and 32 `rtt20_rate10` bursts.
  Native maximum payload is verified at 1247 bytes and Go at 1240 bytes.
- `logs/check-test.log`: 7 audit-rejection tests using the real completed logs
  pass (completed receipts, missing/duplicate trial, edited receipt, forged
  bitmap, invented summary, smoke rejection).

## Results

All 288 bursts completed; `results/results.json` retains every raw log, relay
observation and resource sample. Completion speedup is Go median / native
median (higher is better for native), with 5000-sample paired bootstrap 95%
intervals. Delivery ratios are medians of delivered/count.

| Condition | Payload | Delivery netz/Go | Completion ms netz/Go | Paired speedup (CI95), wins |
|---|---:|---|---|---|
| loopback | 64 | 1.000/1.000 | 0.80/1.98 | 2.343 [1.525, 3.666], 8/8 |
| loopback | 1024 | 1.000/1.000 | 1.32/2.00 | 1.536 [1.241, 2.560], 7/8 |
| loopback | 1240 | 1.000/1.000 | 1.89/4.26 | 1.975 [0.929, 2.630], 6/8 |
| rtt20 | 64 | 1.000/1.000 | 22.53/25.10 | 1.090 [1.014, 1.190], 7/8 |
| rtt20 | 1024 | 1.000/1.000 | 23.34/23.30 | 0.961 [0.932, 1.032], 3/8 |
| rtt20 | 1240 | 1.000/1.000 | 22.76/22.93 | 1.005 [0.853, 1.140], 4/8 |
| rtt20_burst3 | 64 | 0.977/0.977 | 41.66/43.41 | 1.037 [0.999, 1.106], 6/8 |
| rtt20_burst3 | 1024 | 0.977/0.977 | 42.39/42.88 | 1.005 [0.972, 1.039], 4/8 |
| rtt20_burst3 | 1240 | 0.977/0.977 | 42.91/44.10 | 1.036 [0.963, 1.096], 6/8 |
| rtt20_loss1 | 64 | 0.988/0.988 | 41.38/43.64 | 1.066 [0.963, 1.105], 6/8 |
| rtt20_loss1 | 1024 | 0.988/0.988 | 41.95/45.32 | 1.082 [1.001, 1.107], 7/8 |
| rtt20_loss1 | 1240 | 0.988/0.988 | 42.22/44.60 | 1.056 [1.004, 1.129], 7/8 |
| rtt20_rate10 | 64 | 1.000/1.000 | 30.54/31.73 | 1.040 [1.036, 1.111], 8/8 |
| rtt20_rate10 | 1024 | 0.602/0.594 | 105.88/106.05 | 1.004 [0.993, 1.018], 6/8 |
| rtt20_rate10 | 1240 | 0.500/0.492 | 106.04/106.42 | 1.001 [0.998, 1.007], 5/8 |
| rtt20_reorder5 | 64 | 1.000/1.000 | 30.29/29.46 | 0.955 [0.911, 1.104], 2/8 |
| rtt20_reorder5 | 1024 | 1.000/1.000 | 29.44/29.18 | 0.969 [0.903, 1.110], 3/8 |
| rtt20_reorder5 | 1240 | 1.000/1.000 | 29.82/30.61 | 1.006 [0.938, 1.217], 5/8 |

Across 18 paired rows (144 pairs): completion speedup has 6 proven wins, 0
proven losses and 12 crossing intervals (100/144 pair wins); goodput has 7
wins, 0 losses and 11 crossing (102/144); CPU has 14 wins, 0 losses and 4
crossing (131/144); process RSS has 18 wins/0 losses (144/144, native median
about 7.9 MiB versus Go 12.9-13.6 MiB). Wire bytes per attempted byte is
unfavorable to native in 15 rows (3 wins, 24/144 pairs): loopback p64 is 1.600
versus 1.672, but RTT conditions are 1.825 versus 1.733 at p64 and 1.052
versus 1.046 at p1024 because native authenticated handshake/close and FEC
control traffic exceed Go's per-OOB wire saving. `send_ns` measures API return
time, not wire completion: Go queues asynchronously into its sender goroutine,
so native is slower in 16/18 rows; completion timing above measures actual
receipt completion. Rate10 queue loss differs because native's smaller OOB
record fits slightly more datagrams; loss1/burst3 delivery ratios are identical
for the same seeded per-packet loss schedule. Reorder5 shows no proven loss
(medians 0.955/0.969/1.006 crossing). Host load was 30.6-35.0; no absolute
capacity or industry-leadership claim follows, and every crossing/unfavorable
row is retained.

## Reproduce

```sh
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference --output zig-out/bin/kcp-go-oob-peer
zig build build-kcp-native-peer -Doptimize=ReleaseFast
python3 docs/evidence/kcp_leadership/2026-12-19/oob-comparison/build_peers.py
python3 tools/interop/kcp/production/oob/run.py zig-out/bin/netz-kcp-oob-production zig-out/bin/kcp-go-oob-peer --pairs 8 --output docs/evidence/kcp_leadership/2026-12-19/oob-comparison/results
python3 tools/interop/kcp/production/oob/check.py docs/evidence/kcp_leadership/2026-12-19/oob-comparison/results/results.json
python3 tools/interop/kcp/production/oob/check_test.py docs/evidence/kcp_leadership/2026-12-19/oob-comparison/results/results.json
```

The complete strongest-KCP objective remains active. Remaining gates include
the expanded production lifecycle/platform matrix, FEC default-path/adaptation
service qualification, expanded security gates, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead and current-platform reference performance qualification
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `666aea77c1` was pulled (already up to date), reverified
after pull with Debug 394/394 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 398/398 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts (`postpull-layout.log`)
and the independent OOB checker 288 bursts / 18 rows (`postpull-check.log`),
and pushed. `postpull-receipts.json` and `publication.json` record the complete
receipt; `git-pull.log` and `git-push.log` retain the remote branch sequence.
