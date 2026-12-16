# Initial endpoint FEC policy and measured policy effects

The pushed source baseline is c26b6de46109e792471746892c61d6af4f80ab60.
Original netz-kcp-policy-frame-production/scaling binaries and manifests remain
fixed. The current candidate is netz-kcp-initial-policy-production/scaling;
snapshot.py retains its complete patch/new sources, KCP hashes, workload/build
sources, dependency revisions and exact executable hashes. Results preserve
their original controller hashes/source text. ACK-scope metadata added later
to the current runners does not relabel completed runs; pinned-policy.json
records the actual scopes verified from the pinned source.

`runtime.Options.fec_policy` initializes each negotiated FEC connection before
first data. Client and listener policies are independent, dynamic connection
setters override their inherited copy, and a removed/reused ID inherits the
endpoint policy again. Binding validates ages, threshold and configured shard
count before UDP/allocation. Nondefault policy without FEC returns FecDisabled.
Default policy remains group age 5 ms, incoming age 100 ms, minimum one real
data shard and no gap check.

An FEC endpoint's existing plaintext allocation has 16 extra immutable policy
bytes after its exposed packet slice. Its paired allocation/free helpers retain
the complete owned allocation; no packet call sees that tail. Disabled endpoints
allocate no tail. Runtime settings copy every other input field through current
Zig struct reflection, preserving hot state. Layout verification confirms all
73 member offsets and Owner/Peer/Encoder sizes 848/4960/176 match baseline.
Per-peer decoder retention and encoder controls are applied at creation.

Debug has 180 passing tests; ReleaseFast/core/official C interop has 184.
New coverage includes every policy bound, disabled profiles, zero/odd/maximal
packet capacities and overflow, all copied option fields, first group timing,
connection override/reuse, independently configured real UDP client/server
directions and every endpoint/peer allocation failure. The public echo example
uses initial policy and checks inheritance. Existing wrap, partial recovery,
ARQ fallback, cancellation, admission, source, replay and lifecycle tests pass.
Failed @Type migration and report-brace compile attempts are preserved alongside
the final builds. Current Zig uses @Struct with reflected field attributes.

Policy evidence validation rejects missing/duplicate raw reports, mismatched
settings/counts, boolean numeric forgeries, missing peers and rewritten completed
timing. Legacy records remain readable. Smoke matrices verify 3 Go, 16 direct
native and 2 impaired production transfers; these are not qualification rounds.

The primary matrices contain 1168 complete transfers, zero failures and passing
independent checkers: 64 default bulk, 256 default native scaling, 256 same-binary
policy scaling, 384 stock-Go scaling and 208 production service transfers.
Each uses eight alternating rounds and fixed CPU sets. Default native uses
client/server 7/8 and bulk uses 4/5/6. Stock Go uses 12/13. Same-binary policy
comparison reuses 7/8 after default scaling completes; service uses 4/5/6 after
bulk completes. Disjoint simultaneous matrices and unrelated host work limit
absolute-capacity conclusions. All raw records, resource measurements and
unfavorable rows remain intact.

## Default implementation gate

All 16 scaling throughput intervals cross parity; no significant regression or
gain is demonstrated. Three bulk intervals cross parity; no-FEC/congestion has
a small 1.0141 paired gain (1.0006-1.0720, 7/8 wins). These observations do not
establish a general implementation speedup or a strict no-regression bound.

## Same executable, different policies

The baseline uses 5/100 ms, minimum 1 and no gap check. The experimental policy
uses 500/500 ms, minimum 10 and a 500 ms gap on a 10+3 profile. Both versions are
the same executable and retain the same ARQ/crypto/ACK protection scope. Every
connection verifies the actual inherited settings before READY. Timings stop
only after complete byte/checksum receipts. Seven of 16 throughput rows improve;
N8/64 isolated regresses, ratio 0.9323 (0.7357-0.9795, 1/8 wins).

| N256 payload/shape | Default MiB/s | Experimental MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| 64/shared | 1.937 | 3.939 | 2.0802 | 1.8736-2.1155 | 8/8 |
| 64/isolated | 3.009 | 3.769 | 1.2690 | 1.2179-1.8510 | 8/8 |
| 1024/shared | 21.548 | 45.193 | 2.1071 | 2.0494-2.1304 | 8/8 |
| 1024/isolated | 17.357 | 37.268 | 2.1061 | 1.7276-2.1513 | 8/8 |

N256/1024 shared p99 changes 13.268 to 7.808 ms, CPU 2.280 to 1.125 seconds,
and summed process peak RSS 32204 to 38658 KiB. Longer retention is visible in
memory cost. Isolated p99 remains high, 49.365 to 45.532 ms.

## Stock Go and service qualification

Stock-Go full scaling verifies 384 trials/32 rows with 28 throughput intervals
above parity and four uncertain rows. N256/1024/FEC shared is 43.449 versus Go
23.961 MiB/s, paired 1.7901 (1.5634-1.9197, 8/8 wins), p99 8.282 versus
16.772 ms. Wire bytes per client application byte are 2.953 versus 3.512; CPU
is 1.171 versus 1.767 seconds and summed process peak RSS 38640 versus 87560
KiB. Isolated is 37.407 versus 23.961, ratio 1.5354 (1.3893-1.6693), but p99
is still 47.185 versus 16.772 ms. These are measured on this shared host.

Production uses congestion enabled and FEC 10+3 across loopback, RTT20,
RTT20/loss1, a shared 10 Mbit/s drop-tail cap, burst-three loss and seeded
5 ms reordering. All 208 transfers/13 rows verify actual policy, byte receipt,
CPU and after-exec process RSS. Eight intervals exceed parity. RTT20 bulk loses,
1.062 versus Go 1.097 MiB/s, ratio 0.9698 (0.9608-0.9784, 1/8 wins). Loss/burst
bulk and capped rows have uncertain ratios; none are discarded. Reorder bulk
improves 1.1433 (1.1143-1.2057, 8/8 wins). Burst echo p99 is 102.369 versus
156.388 ms, loss echo p99 26.749 versus 50.368 ms. The requested service matrix
passes delivery verification, not unrestricted capacity or universal latency.

Pinned kcp-go f7d332cad5a5abc5ded9bc02f89f81803ffff866 emits parity only on full
groups with a 500 ms final-packet gap. It retains groups by a three-group
distance, without elapsed-time expiry. Native keeps eight bounded groups, with
500 ms expiry in this experiment, and seals/skips small groups at 500 ms. Native
protects data/window control with FEC; pure ACKs retain AEAD. Go protects all ARQ
output with FEC. Native authenticated handshake/replay/key epochs and 44/11-byte
crypto/FEC overhead also differ from Go's static PSK/random nonces and 28/8 bytes.
These differences and the N8/service losses prevent a uniform default promotion
or an industry-leading claim from this experiment.

## Current profile and remaining goal

The fixed experimental candidate's separate 1/2 CPU profile verifies 262144000
bytes in each direction and the actual 500/500/10/500 policy. Both captures have
zero lost samples. Clock reads consume 19.93/21.39% of client/server user cycles.
Raw captures are retained losslessly as gzip with SHA256 checks in
../initial-policy-profile/. Instrumented times and inherited perf-wrapper RSS
do not rank throughput or memory.

Next optimize repeated clock and shared wake work with current provenance, then
qualify matched ACK protection, sparse loss-repair deadlines and adaptation.
Pacing and every original lifecycle/security/resource/official ikcp/QUIC gate
remain open. The full Linux/aarch64 objective stays active. This functional
checkpoint is complete only after commit/pull/reverification/push succeeds.
