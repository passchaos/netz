# Prompt batch candidate: complete 4 MiB pairs

Fixed generation-layout production baseline against the prompt UDP batch
candidate, eight alternating rounds, CPUs 9/12/13. All 64 transfers verify
receiver-completed byte-count/checksum receipts and pass the independent checker.
Complete manifests, raw logs, CPU/RSS observations and every outlier remain in
results.json. No sender-only enqueue rate is reported.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired gain | Wins | 95% interval |
|---|---:|---:|---:|---:|---|
| No FEC, congestion off | 177.758 | 238.161 | 1.341 | 8/8 | 1.334-1.352 |
| No FEC, congestion on | 182.893 | 241.311 | 1.323 | 8/8 | 1.308-1.343 |
| FEC, congestion off | 144.901 | 188.789 | 1.307 | 8/8 | 1.302-1.312 |
| FEC, congestion on | 147.522 | 183.839 | 1.265 | 7/8 | 1.037-1.283 |

All four intervals exceed parity. The slow FEC/congestion pair is retained.
Profiles retain AES-256-GCM, MTU 1280, windows 256, immediate ACK policy,
FEC 10+3 and the original 5 ms partial-group deadline. This is an internal
implementation gain on a shared host; full cross-implementation and
service/security/resource/platform acceptance still remain required.
