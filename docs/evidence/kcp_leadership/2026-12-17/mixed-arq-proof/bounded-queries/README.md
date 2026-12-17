# Policy-aware short-RTT FEC qualification

Starting checkpoint: `85a3e9e06dc592ff66268f1d109db7aa02a0b19a`.
The complete strongest-KCP objective remains active. This verified internal
change is saved on experimental `kcp-notification-policy`; remaining whole
current-platform acceptance requirements are not closed by these results.

## Concrete problem and resulting behavior

Instrumented byte-verified N256/shared workloads reject the mixed ACK/PUSH
hypothesis and identify the actual small-message gate: sampled RTT at most the
5 ms group age prevents clean delivery history and receiver feedback, despite
zero observed excessive jitter, retransmission or large receiver gaps.
The [parent evidence](../README.md) retains both diagnostic identities and
eight peer transfers. These diagnostics are not throughput qualifications.

The change removes the RTT-greater-than-group-age requirement while retaining
sampled RTT, the existing jitter limit, 32 fresh authenticated delivery advances,
matched/fresh directional receiver reports, reset/retry/key budgets, legacy
fallback and the original retention-bounded parity delay. The first wave still
recovers every actual data shard. A shared FEC predicate starts new queries only
when redundant parity exists under the current minimum/gap policy or selected
coded limit. Pending legacy retries retain their original bounds. Raw, unknown,
control and full-recovery groups preserve their configured behavior.

The exact old baseline fails two real UDP regressions (262/264 pass), with
expected two FEC packets but actual three and missing short-RTT query. V1 then
passes quality and improves critical N256 workloads but is rejected after two
native throughput losses. All 544 checked native trials, 246 completed partial
Go trials and interrupted raw data remain; partial Go is not a qualified matrix.
The verified terminal lifecycle and parser retry are in the parent evidence.

The count-only repair is separately frozen before refinement. Its new policy
test fails (266/267 pass, expected zero queries, actual two), demonstrating
minimum-policy and gap-policy traffic without parity. The final shared predicate
fixes both and preserves already selected coded output. All old sources, failures
and three candidate identities remain distinct and reproducible.

## Correctness and fixed source

267 Debug and 271 ReleaseFast/official-C tests, public authenticated FEC echo and
both optimized peer builds pass. Real UDP erasure tests at 20 ms and 2 ms RTT
drop data and first parity; the tail recovers with zero ARQ retransmissions and
zero retained receiver bytes. Nearby tests cover continuous short-RTT delivery,
actual encrypted queries and all eight ineligible/policy-disabled cases. The
authenticated fixture is extracted into its owning feedback directory.

Owner/Peer/Encoder remain 848/4960/176 bytes, with all 73 original member offsets
unchanged. No field, allocation, wire format or parameter is added. Completed
build receipts precede freezing `short-rtt-bounded-queries`. Exact runtime/new
test sources, unchanged workload/dependency identities and binary hashes are
preserved in both manifests and actual DWARF layouts.

## Complete current-platform qualification

All 1616 final transfers independently pass: 32 critical, 64 direct sixteen-pair
V1/V2, 512 native scaling, 384 pinned Go scaling, 192 six-link echo, 208 stock-Go
service, 64 ordinary native bulk and 160 sixteen-pair followups. Every benchmark,
checker and resource receipt returns zero. Each sequence runs serially;
`commands.json`, `qualify.py`, all runner/stage logs and separate receipts retain
exact execution. `assessment.json` keeps every unfavorable original row.

The complete native matrix's two proven throughput gains are the principal gaps:

| N256/shared/FEC | Throughput ratio and 95% interval | CPU cost ratio | UDP cost ratio |
| --- | --- | ---: | ---: |
| 64 bytes | 1.24143 (1.09762–1.26121), 8/8 | 1.22391 | 1.34375 |
| 1024 bytes | 1.21691 (1.10399–1.24581), 8/8 | 1.20552 | 1.37596 |

Throughput is candidate/baseline; lower-is-better cost ratios are baseline/
candidate. CPU and UDP intervals favor the candidate: paired costs fall about
18.3%/17.0% and 25.6%/27.3%. Both p99 intervals cross parity. The 64-byte full
matrix RSS interval favors the candidate; 1024-byte RSS crosses with an
unfavorable median. The earlier critical RSS loss remains preserved.

Native original rows retain N1/1024/isolated/FEC and N64/1024/shared/no-FEC
throughput losses, N8/64/shared/FEC and N64/64/shared/FEC p50 costs, two small CPU
costs and a tiny wire cost. Five targeted sixteen-pair followups cover the native
throughput/p50/CPU costs and burst/1024 echo CPU/p50 loss. Those targeted losses
do not repeat as unfavorable intervals; unfavorable medians and original rows
are not replaced or hidden. The tiny original wire row remains explicit.
The burst followup adds a small RSS cost (7582 versus 7588 KiB, paired 0.99921,
0.99868–0.99974). This is not strict all-resource non-regression evidence.

All 32 pinned Go scaling throughput and p50 intervals exceed parity:

| N256/shared/FEC | netz / Go MiB/s | Paired ratio and 95% interval |
| --- | --- | --- |
| 64 bytes | 3.24311 / 2.36422 | 1.34099 (1.29684–1.41737) |
| 1024 bytes | 31.16934 / 30.10183 | 1.03672 (1.00907–1.05826) |

Scaling resource intervals favor netz CPU in 31/32 and executable-sampled RSS
in 32/32. Shared N256/1024/FEC CPU remains more expensive, 1.58375 versus
1.52183 s (paired 0.96313, 0.94236–0.96889). Four isolated p99 rows and 25/32
wire rows favor Go. Isolated N256/1024/FEC p99 is 50.28950 versus 13.46580 ms.
Shared 64/1024 wire is 14.09742/5.94411 versus Go 8.19646/3.51228 UDP bytes
per application byte. Runtime, security, partial FEC protection and packet
overhead differences remain explicit in the reference receipts.

Stock-Go service has seven proven primary wins, five crossing and one loss:
pure RTT20 bulk paired 0.96366 (0.94925–0.99106), with unfavorable median
1.06772 versus 1.10488 MiB/s. Ten of thirteen CPU and all thirteen sampled RSS
intervals favor netz; eleven wire intervals favor Go. All four ordinary native
bulk throughput, CPU, GNU time RSS and wire intervals cross parity.

CPU covers process lifetime including setup/close. Scaling/service RSS is sampled
for the actual executable; ordinary bulk GNU time RSS is a different scope.
Shared-host load limits absolute capacity claims. Live upstream heads match the
pinned official KCP and kcp-go versions in `upstream-heads.json`.

## Remaining full objective

The whole functionality/performance objective stays active. Isolated tails,
service/bandwidth gaps and every original current-platform security/lifecycle/
resource/current-reference requirement in ACCEPTANCE.md remain required.
`SOURCE-AUDIT-NEXT.md` anchors the next direct ACK/RTT regression and receive
scheduling investigation in current source and measured distributions. The
32/32 Go throughput result does not establish industry-leading completion.
