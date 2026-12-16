# OOB key-update confirmation recovery

The pre-fix source is `dc53dfc358212f53cec15df3a82ef986fff39385`, saved on
`kcp-notification-policy`. The real UDP reproduction stops the fifth OOB
message with `KeyUpdatePending` after dropping encrypted epoch-1 confirmations.
The named original run passes 203/204 tests and retains its failure in `logs/`.
The first repair additionally fails the simultaneous-update test: both peers
can consume their epoch budget before generating another confirmation pong.
That full Debug run passes 211/212; its failure is also preserved.

The repair keeps one lazily allocated state per negotiated OOB peer, containing
one encrypted empty ping and one encrypted empty pong. Sender probes retry at
100 ms intervals, including failed output attempts, without another seal or
nonce. Unconfirmed application traffic reserves the last packet record for a
control reply. A cached pong lets simultaneous updates recover even after both
transmit budgets are exhausted. Ordinary fresh pongs still use fresh packets
while their budget allows. The non-OOB send branch retains its direct path.

Only a correctly routed, current nonzero receive-epoch, already-seen empty ping
can request a duplicate confirmation. Its AEAD tag is verified again using the
existing authentication-failure budget, and duplicate replies are limited to
one attempt per 100 ms per peer. This path never delivers application data,
advances replay or receive-key state, confirms TX from the replayed header, or
refreshes idle time. Cached replies contain authenticated ciphertext only.

OOB sends wait on `KeyUpdatePending` under their original deadline and exact
connection instance. Lazy allocation fails before sealing application data;
queue destruction owns both the metadata and optional cache. Auxiliary probe
output failure after successful application output cannot turn that success
into an error that encourages duplicate application sends.

The final Debug suite passes 213 tests. ReleaseFast passes 213 KCP tests plus
four current official C interop tests, 217 total; both ordinary benchmark peers
and public authenticated FEC echo build and run successfully. Coverage includes eight ordered real
UDP OOB messages through another update on 1 and 4 executors, identical probe
ciphertext, simultaneous duplex recovery, all AEAD suites, forged tags and
authentication exhaustion, exact duplicate reply limits, unchanged idle/replay/
RX/TX-confirmation state, lazy allocation failure and cleanup, bounded retry
after output failure, and timeout/cancel/abort/shutdown/remote close under both
notification policies. Failed, intermediate and final verification logs stay
in `logs/`; the filter-only no-match attempt is a harness failure and is not
counted as a protocol reproduction.

Performance qualification uses pre-fix and final source with identical current
benchmark/build files and dependency revisions. `-Dkcp-oob-bench=true` makes the
native echo driver use negotiated datagrams, reports the actual workload flag,
and verifies each datagram's exact length. `oob.py` alternates fixed binaries
for 64/1024-byte echoes with negotiated FEC off/on, 500 measured and 100 warmup
messages per transfer. Its checker re-reads raw receipts, workload flags, exact
byte checksums, coverage and executable-specific process RSS. These short
steady-state echoes measure overhead; forced key-update loss is covered by the
runtime tests above. OOB remains best-effort delivery under application loss.

Actual fixed OOB binaries retain Owner/Peer/Encoder sizes 848/4960/176 and all
73 original member offsets. DWARF reports Queue 64, ReaderState 24 and the
optional confirmation cache 112 bytes. Negotiated OOB queue metadata uses two
16-byte optional-slice slots, adding 16 bytes per OOB queue; the cache adds one
112-byte allocation only when key-confirmation work first needs it. Record this
cost explicitly rather than inferring zero overhead from unchanged hot structs.

The full original industry-leading KCP objective remains active. This repair
does not establish industry-best throughput, tails, resource use or protocol
leadership. Default notification costs, isolated tails, FEC wire efficiency,
automatic scheduling, pacing/adaptation and full current official ikcp/QUIC
service comparisons still need qualification.

## Final fixed-source performance checkpoint

All 192 primary transfers independently pass: 64 ordinary 4 MiB bulk, 64 shared
connection scaling (N64/N256, 1024 bytes, FEC off/on), and 64 OOB echoes. No failed
primary transfers were removed. Bulk and scaling throughput intervals all cross
parity; this does not establish a strict no-regression bound. Scaling p50/p99,
CPU, executable-specific RSS and wire ratios remain in `scaling-resources.json`.
OOB records include the same resource metrics and all raw receipts.

| Ordinary configuration | Candidate/baseline throughput | 95% paired interval |
|---|---:|---|
| native_cc | 0.98891 | 0.94325–1.04334 |
| native_fec_cc | 1.02826 | 0.99813–1.22119 |
| native_fec_immediate | 1.00185 | 0.96724–1.08226 |
| native_immediate | 0.98814 | 0.95366–1.02860 |
| Shared N64, FEC off | 1.00829 | 0.99264–1.11556 |
| Shared N64, FEC on | 0.98606 | 0.88110–1.09170 |
| Shared N256, FEC off | 0.97235 | 0.93150–1.09773 |
| Shared N256, FEC on | 1.04729 | 0.97929–1.10626 |

| OOB echo | Baseline p50 µs | Candidate p50 µs | Baseline/candidate p50 | 95% paired interval |
|---|---:|---:|---:|---|
| 64 bytes, FEC off | 20.120 | 20.139 | 1.00384 | 0.99317–1.01116 |
| 64 bytes, FEC on | 20.203 | 20.291 | 0.99702 | 0.99227–1.01570 |
| 1024 bytes, FEC off | 23.690 | 23.857 | 0.99245 | 0.98796–0.99962 |
| 1024 bytes, FEC on | 23.486 | 23.677 | 0.98995 | 0.98294–1.00666 |

OOB 1024/no-FEC p50 has a measured paired cost of about 0.75%: its interval
0.98796–0.99962 lies below parity. The two process medians are 23.690 and
23.857 µs. Every OOB p99 and CPU interval crosses parity. Three OOB RSS rows
(64/FEC, 1024/no-FEC, 1024/FEC) also have small measured costs: paired
baseline/candidate ratios 0.99866, 0.99812 and 0.99839, with intervals below
parity. OOB wire bytes match exactly in every row. Retain these costs; the
repair is an experimental functionality save point on this branch, not a
performance adoption or completion of the original goal. The next performance
change should remove avoidable confirmation work from already-confirmed OOB
sends and requalify against these fixed sources.

`commands.json` records the build and benchmark arguments. The independent
bulk/scaling/OOB checkers pass, and the OOB checker additionally rejects a
missing transfer, a forged byte checksum and a false actual-workload flag.
These rejection checks are preserved separately from primary transfer results.
Host load and process-lifetime setup/drain resources remain part of the scope;
no measurement here is an isolated steady-state resource or universal bound.
