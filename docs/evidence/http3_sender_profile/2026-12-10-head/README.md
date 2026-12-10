# HTTP/3 download sender profile at `0e4aeb10` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
revision `0e4aeb10`. Workload: netz-client + netz-server HTTP/3 download,
4 streams x 4 MiB, 1 warmup + 100 measured, PMTUD off (benchmark standard).

## Method

`perf record -F 999 -g -p <server pid> -- sleep 5` during the steady state;
4,941 samples. `perf report --stdio --no-children`, top 120 lines:
[perf-report.txt](perf-report.txt).

## Result

Self-time is spread; no single protocol hotspot:

| symbol | self |
| --- | --- |
| runBenchmark (harness) | 4.03% |
| memcpy (mostly Frame.writeAssumeCapacity) | 3.21% |
| PreparedPacketProtectionKeys.protect | 2.91% |
| retransmitPacketThresholdLosses | 1.83% |
| Queue.applyAck | 0.87% |
| Queue.entryAcked | 0.87% |
| Queue.trackSentWithRefs | 0.80% |
| SentPacketTracker.sentInFlightAtWithStoredMetadata | 0.78% |
| SentPacketTracker.applyAckDetailedForProbeValidated | 0.71% |

The ACK/recovery subtree is about 5-6% in total, down from the 9.54%
`Queue.applyAck -> memmove` attributed before `3e9a74eb`. Loss detection is
now the largest single protocol function at 1.83%.

## Conclusion

The recovery-queue ACK retirement removed the dominant ACK-processing
hotspot; the remaining sender CPU is spread across frame encoding, AEAD,
loss detection and the harness. No further single ACK-path optimization is
indicated by this profile. The earlier feedback-cadence note stands: the
extra ACK datagrams are a throughput-necessary cost (thinning them hurt the
peer sender), and any further gain needs an I/O-model or batching change.
