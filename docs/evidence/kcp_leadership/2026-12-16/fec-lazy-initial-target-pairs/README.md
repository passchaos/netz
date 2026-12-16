# Initial FEC lazy candidate: retained target pairs

Fixed pushed UDP batch baseline `60451d062` versus the first FEC candidate.
This candidate removes encoder virtual-column zeroing and receiver eager group
zeroing, while retaining eager physical-shard padding. Eight alternating rounds
at N256, payload 64/1024, FEC 10+3, shared endpoints and CPUs 7/8.
All 32 transfers verify byte identity/completion/resources and pass the independent
qualification checker. Complete source patches, binary hashes and all raw logs
are retained in results.json.

| Payload | Baseline MiB/s | Initial MiB/s | Paired gain | Wins | 95% interval | Baseline CPU s | Initial CPU s |
|---|---:|---:|---:|---:|---|---:|---:|
| 64 | 1.603 | 2.056 | 1.279 | 8/8 | 1.241-1.306 | 1.935 | 1.488 |
| 1024 | 18.842 | 21.309 | 1.132 | 7/8 | 1.077-1.150 | 2.624 | 2.314 |

The slow 1024-byte pair is retained. The next candidate also defers physical
padding until the actual coding length is known; it needs its own qualification.
These target gains do not establish industry leadership or complete any open gate.
