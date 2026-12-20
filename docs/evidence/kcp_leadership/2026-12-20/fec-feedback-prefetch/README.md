# FEC receiver-report scheduling experiments

The sender can reach 32 clean ACK progress events while its first
authenticated receiver report is outstanding. A four-run diagnostic per
link profile logged parity emission and group seals from an isolated
Debug build at `9b8ce059b7`. Each transfer delivered 512 KiB in 32 KiB
application chunks. The trace records the sender's parity before UDP
and authentication overhead. Logs are emitted after the transfer.

| Link | Baseline parity records awaiting a report at 32 clean events | First query at 10 events | First query at 16 events before queued PUSH |
|---|---:|---:|---:|
| RTT 20 ms, 10 Mbit/s | 4.5 | 0 | 1.5 |
| RTT 20 ms | 48 | 0 | 0 |
| RTT 20 ms, 1% loss | 54 | 31.5 | 42 |

Values are medians over four diagnostic transfers per cell. The 10-event
candidate used `min(data_shards, 16)` and kept the 32-event adaptation gate.
It passed an initial Debug run and failed the default FEC service test in
the final Debug run. The test expected three parity records after loss
and counted six. The 16-event
candidate kept both existing thresholds and changed the send order only
for the first report query with a backlog. Its added regression checks the
query ahead of the next PUSH and the short-send path with a one-segment
window. The regression fails against the original scheduler with a data
frame in place of the query. The 16-event candidate passed 425 Debug and
429 ReleaseFast tests, including four official C interop cases in ReleaseFast,
and the authenticated FEC echo in both modes.
[Diagnostic logs](group-diagnostics.tar.gz) · [Audit](trace-audit.json) · [Build and test logs](logs/)

## Fixed ReleaseFast comparison

The baseline uses the published direct compact ACK image. The candidate
uses the [16-event source patch](prefetch16.patch). The relay starts
with the same random seed on both sides of each pair. The ordering
change can move a seeded drop to a different record. Sixteen pairs per
row alternate baseline-first and candidate-first. All 256 transfers
completed with verified byte counts and checksums. CPU and wire use
the sum across both peers, with fixed worker CPUs 4, 5 and 6 and
controller CPU 2. Ratios are candidate/baseline with 95% paired bootstrap
intervals. [Audit](paired-audit.json) · [All original pair receipts](paired-results.tar.gz)

| Link and payload with FEC | Bulk throughput ratio | Throughput wins | UDP bytes ratio |
|---|---:|---:|---:|
| RTT 20 ms, 10 Mbit/s, 512 KiB | 1.002 [0.973, 1.021] | 8/16 | 0.993 [0.988, 0.998] |
| RTT 20 ms, 10 Mbit/s, 2 MiB | 0.985 [0.960, 1.030] | 7/16 | 0.998 [0.997, 0.999] |
| RTT 20 ms, 512 KiB | 1.010 [0.983, 1.022] | 10/16 | 0.910 [0.900, 0.914] |
| RTT 20 ms, 1% loss, 512 KiB | 0.907 [0.855, 0.980] | 3/16 | 0.938 [0.918, 0.956] |

All four plain throughput intervals cross parity. The instrumented Debug
runs showed an increase from 1 to 3.5 median retransmissions in the
loss1 row. The ReleaseFast loss1 medians were two on both sides, so the
Debug count increase does not explain the measured ReleaseFast slowdown.
Both candidates were withdrawn. The previous direct compact ACK
qualification remains the current reference against QUIC. Its 10 Mbit/s
throughput ratios are 0.814 for plain and 0.722 for FEC.
[Direct compact ACK reference](../direct-compact-ack/README.md)

## Reproduce

Use a separate checkout at `9b8ce059b7`. The [trace build receipt](trace-inputs.json)
records the diagnostic source and instrumentation hunks. Apply
[early-group.patch](early-group.patch) or [prefetch16.patch](prefetch16.patch)
before instrumentation to rebuild the corresponding experiment. Build
the instrumented peer with `zig build build-kcp-native-peer -Doptimize=Debug`
and pass that binary and an empty output path to `run_trace.py`.
The archive includes 12 extra baseline transfers from a replay of that
runner, separate from the three-way diagnostic comparison.
Keep the instrumentation out of ReleaseFast performance images. The
[baseline manifest](../direct-compact-ack/candidate-native.manifest.json)
and [candidate manifest](candidate-native.manifest.json) identify the
fixed ReleaseFast binaries.

Run the following from the repository root. Set `baseline` and `candidate`
to the fixed ReleaseFast peer paths. The paired receipt audit reads the
original binary paths stored in `results.json` to verify their hashes.

```sh
evidence=docs/evidence/kcp_leadership/2026-12-20/fec-feedback-prefetch
harness=docs/evidence/kcp_leadership/2026-12-20/timeout-flight-recovery
out=zig-out/kcp-fec-prefetch-replay
mkdir -p "$out"
tar -xf "$evidence/group-diagnostics.tar.gz" -C "$out"
python3 "$evidence/check_trace.py" "$out" "$evidence/trace-inputs.json"
taskset -c 2,4,5,6 python3 "$harness/compare_bulk.py" "$baseline" "$candidate" \
  --conditions rtt20_rate10 rtt20 rtt20_loss1 --pairs 16 --output "$out/paired16"
python3 "$harness/check_bulk.py" "$out/paired16/results.json"
```
