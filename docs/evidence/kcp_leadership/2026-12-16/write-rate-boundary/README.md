# Connection application-byte rate limits

The fixed source baseline is pushed `f79519ac54f330492927e33266235011375f2524`.
The production candidate admits application bytes before ARQ enqueue, using
integer nanosecond credit and a per-instance optional endpoint store. Zero rate
disables the limit; zero burst selects one second of credit. Reconfiguration
starts a fresh full burst. A message larger than its burst rejects atomically;
empty messages consume no credit. Protocol, FEC, retransmission and OOB bytes
are excluded.

Writes retain exact accepted prefixes through deadline, cancellation and output
errors. The bucket charges the accepted prefix even if subsequent output fails.
Rate waits release state, poll UDP/timers and wake on dynamic configuration,
abort, endpoint shutdown and authenticated remote close. Other connections keep
their own credit. Removing the last limit frees its store and restores the nil
path. No Peer fields are added. DWARF diagnostics record Peer 4960/4960 bytes
and Owner 848/848 bytes; Owner field offsets change and remain in owner-layout.json.

## Functional verification

- Final Debug: 146/146 tests.
- Final ReleaseFast/core/official ikcp interop: 150/150 tests.
- Windows GNU compilation, formal 32-bit bucket compilation, authenticated
  UDP echo and production/scaling builds pass.
- Real UDP tests cover stream prefixes/resumption, FEC off/on, atomic/empty
  messages, one/four executors, two limited peers, OOB, dynamic disable,
  invalid configuration, cancellation, local abort, endpoint shutdown, remote
  graceful close, failed output, allocation failures and reused wire IDs.
- The evidence checker has five regression tests for forged rate, duplicate
  configuration, missing process RSS and fabricated completion timing. The
  controller-RSS regression and the original complete 448-transfer checker
  remain passing.

All initial failures and build logs are retained in launch-and-build-logs/.
The initial release launch used a nonexistent example target and ran no workload;
the corrected launch uses run-kcp-echo. The initial runtime helper name conflict
and its correction are preserved. Fixed manifests embed source patches, new
rate sources, workload sources, version and binary hashes.

## Default performance

Eight alternating fixed-binary rounds verify all 64 four-profile 4 MiB transfers
and all 256 native scaling transfers. Both independent checkers pass.
The scaling matrix covers N1/N8/N64/N256, 64/1024-byte payloads and FEC off/on
on shared endpoints. All 16 scaling throughput intervals cross parity; no
statistically significant regression or general improvement is established.

| 4 MiB profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval |
|---|---:|---:|---:|---:|
| No FEC, congestion off | 233.908 | 231.401 | 0.9953 | 0.9732–1.0170 |
| No FEC, congestion on | 235.080 | 239.097 | 1.0128 | 0.9953–1.0459 |
| FEC, congestion off | 187.302 | 187.709 | 1.0033 | 0.9983–1.0077 |
| FEC, congestion on | 189.007 | 189.842 | 1.0049 | 1.0016–1.0100 |

These default results demonstrate no significant regression in the requested
matrices. They do not establish a strict no-regression bound or industry
leadership. An unrelated zkv compilation overlapped the smoke and beginning
of default pairs; shared-host load and every slow sample remain explicit.
Our builds completed before these timing matrices. Peer CPUs are 7/8 for
scaling and 9/12/13 for bulk/production, with controller CPU 0.

## Rate comparison scope

Smoke verifies 16 real completed transfers / eight paired rows: 256 KiB,
loopback/RTT20, FEC off/on and congestion off/on. At 1048576 bytes/s with a
65536-byte burst, native loopback completes around 187.8 ms, above the 187.5 ms
credit lower bound. All effective burst/configuration, byte checksums and
executable-verified process RSS samples match.

The full six-link stock-Go bulk matrix completes all 384 transfers / 24 paired
rows with zero failures, and the independent qualification checker passes.
It uses eight alternating rounds, 4 MiB loopback and 512 KiB delayed/link-limited
workloads, FEC off/on and congestion off/on. Native median 4 MiB limited
completion is 3.937779 s versus Go 3.935333 s; the native credit lower bound is
3.9375 s. Two ratio intervals exceed parity, while most are below it. These
are cap-limited scheduling/transport results, not unrestricted capacity wins.
The additional eight-round 64/1024-byte loopback echo matrix verifies all 128
transfers / eight paired rows, zero failures, and passes independent qualification.
All eight p50 ratio intervals exceed parity and all median p99 values are lower.
For 64-byte no-FEC/congestion-off, native p50/p99 are 21.5/22.5 us versus
Go 33.5/42.9 us. For 1024-byte FEC/congestion-off, they are 0.9760/0.9822 ms
versus 1.0928/1.1312 ms. The 1024-byte case exercises the active byte limit;
64-byte traffic fits the initial burst. This qualifies these requested workloads
only. Source and complete evidence are saved together, followed by the required
commit/pull/reverification/push sequence before declaring the checkpoint complete.

Both peers request the same rate/burst. Native checks credit before enqueue;
pinned stock kcp-go waits after enqueue using public SetBucket. This timing
difference can account for about one RTT in delayed limited completion.
Pinned juju/ratelimit v1.0.2 permits up to 1% rate quantization error. For this
request it selects one byte/953 ns (1049317.943 bytes/s, +0.07076%), while
native uses exact integer credit. The derivation is preserved in
go-rate-quantization.json and is confirmed by the public Bucket.Rate probe in
go-rate-probe.go / go-rate-probe.json, run after the full bulk matrix ended.
Cap-limited throughput is not unrestricted capacity ranking.

All unfavorable rows remain in write-rate-production/results.json and raw logs.
For example, RTT20 no-FEC/congestion-off is 1.0917 versus 1.1426 MiB/s (ratio
0.9552); the extra completion time is about one RTT. Shared 10 Mbit/s no-FEC
is 0.7594 versus 0.9077 (ratio 0.8519), and FEC is 0.5863 versus 0.6792
(ratio 0.8580). These bandwidth/packet work gaps remain genuine follow-up work.

CPU is wait4 process-lifetime usage, including setup and drain. RSS is each
peer's VmHWM sampled only after /proc/pid/exe matches its fixed binary. Missing
RSS samples fail the run; inherited ru_maxrss remains raw evidence only.
Native all-parity/5 ms partial-group service and stock Go full-group/500 ms
service are unchanged and remain separate comparison policies.

The complete user objective stays active. Data-only FEC recovery, protection
policy/pacing/scheduling, expanded lifecycle/security/resource/platform gates,
current official ikcp/QUIC comparisons and all original acceptance remain open.
