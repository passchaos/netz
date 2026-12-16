# Confirmed OOB send qualification

The current checkpoint is `ff651c11d05c1d39537f062af6c85e689c5375ad` on
`kcp-notification-policy`. Its fixed ordinary/scaling/OOB binaries were checked
against their actual SHA-256, every current runtime source and all driver files
before editing. Their manifests are preserved here. The original pre-repair
OOB baseline is `dc53dfc358212f53cec15df3a82ef986fff39385`, compiled with the same
current benchmark drivers. Both baselines remain fixed.

The previous repair's OOB 1024/no-FEC p50 has a paired cost of about 0.75% relative
to the original source. This change targets confirmation work on an OOB record
whose transmit epoch is already confirmed and whose packet/byte budgets allow
that record. It still calls the original Context.seal and sendFrom; nonce,
packet/byte limits, deadlines, exact peer instance and output errors keep their
existing checks. Pending or due updates still use cached probes, reserved
control records and the original confirmation retry path. Pong/control and ARQ
packets retain their previous paths.

A new real UDP regression also establishes a functionality problem in the
checkpoint: after an authenticated receive-key update confirms TX, an OOB send
tries to allocate optional confirmation storage even though it has no probe
work. A failing cache allocator returns OutOfMemory before any application
record is sent. The original suite passes 213/214, with this new test failing.
The first candidate passes 214 Debug and 218 ReleaseFast/official C tests. A
second regression uses public APIs: receive a remote key update while the
confirmation allocator fails, observe OutOfMemory from the read, then keep that
allocator failing and require a successful local OOB send and exact peer
receipt. This is a reachable receive-update state with TX still at epoch zero.
Both regressions fail on the unchanged ff651c11d runtime, 213/215, and the final
candidate passes 215 Debug tests plus the public encrypted FEC echo. The initial
test additionally checks exactly one packet-number increment and no cache
allocation. Final production binary identities are checked only after the
corresponding builds complete; an existing file during compilation is not proof.
The failed read is an OOB allocation failure; no reliable delivery guarantee is
claimed for that record. Existing lost
confirmation, simultaneous budget exhaustion, replay/rate limits, nonce limits,
allocation/output failures and both policies' cancellation/close tests remain.

Machine-code sizes are recorded separately: the original Peer.send is 3136
bytes with seal inlined; the repair has Peer.send 1152 and Context.seal 3212
bytes as separate functions. This identifies a code-generation change; it is
not evidence that it caused the measured latency cost. Candidate symbols,
actual layouts and paired runtime measurements determine the conclusion.

Use identical fixed drivers and dependency revisions. Compare the candidate
against both the repair checkpoint and the original source for OOB 64/1024-byte
echoes with negotiated FEC off/on, 500 measured plus 100 warmup messages and
eight alternating rounds. The original oob.py independently re-reads every raw
receipt, actual workload flag, exact checksum and executable-specific RSS.
Also verify fixed ordinary 4 MiB bulk and N64/N256 shared 1024-byte scaling
against the repair checkpoint. Preserve every failed, slow, negative or partial
attempt, all source/dependency/binary provenance and all resources.

The whole industry-leading KCP objective remains active. This change does not
replace the original functionality/performance/security/service/resource gates
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). Default notification costs,
automatic scheduling, isolated tails, FEC efficiency, adaptation/pacing and full
current official ikcp/QUIC/stock-Go qualification remain required.

## Final qualification

The final source passes 215 Debug tests and 215 ReleaseFast KCP plus four
official C interop tests (219 total). The public encrypted FEC echo passes.
Both original-code regression failures are preserved. All 256 primary transfers
pass independent byte/resource checks: 64 OOB versus the repair, 64 OOB versus
original source, 64 ordinary 4 MiB bulk and 64 N64/N256 shared scaling. No primary
failures or slow/negative rows were removed.

| OOB comparator | Payload | FEC | Baseline/candidate p50 | 95% paired interval |
|---|---:|---|---:|---|
| repair | 64 | off | 1.00809 | 0.98907–1.02191 |
| repair | 64 | on | 1.00343 | 0.99354–1.01442 |
| repair | 1024 | off | 1.00409 | 0.99453–1.01324 |
| repair | 1024 | on | 1.00120 | 0.98955–1.00352 |
| original | 64 | off | 1.00418 | 0.99956–1.01367 |
| original | 64 | on | 1.00184 | 0.99995–1.01056 |
| original | 1024 | off | 1.00545 | 1.00081–1.01650 |
| original | 1024 | on | 0.99309 | 0.98838–1.00781 |

Original-relative 1024/no-FEC p50 is 1.00545 (1.00081–1.01650), a small
current measured gain. Its process medians are 24.0745 and 23.9025 µs. The
other original-relative p50 intervals and every repair-relative p50 interval
cross parity. Every OOB p99 interval crosses parity. Repair-relative 64/no-FEC
process-lifetime CPU has a gain, ratio 1.01203 (1.00231–1.02281); other OOB CPU
intervals cross parity. OOB wire bytes match exactly in every row.

Original-relative OOB RSS still has costs: 64/no-FEC ratio 0.99757
(0.99677–0.99946), and 1024/no-FEC 0.99731 (0.99624–0.99892). The original
comparison includes the entire key-confirmation repair and its 16-byte extra
queue metadata plus optional 112-byte cache; it does not isolate this branch
change. All repair-relative OOB RSS intervals cross parity. Keep both costs.

| Ordinary comparator (repair) | Candidate/baseline throughput | 95% paired interval |
|---|---:|---|
| native_cc | 1.00545 | 0.97869–1.01087 |
| native_fec_cc | 1.00125 | 0.98391–1.01244 |
| native_fec_immediate | 0.99212 | 0.96092–1.00297 |
| native_immediate | 1.01082 | 0.98188–1.02414 |
| Shared N64, FEC off | 1.00116 | 0.98646–1.01199 |
| Shared N64, FEC on | 1.00729 | 0.97761–1.02342 |
| Shared N256, FEC off | 0.99401 | 0.97202–1.02020 |
| Shared N256, FEC on | 0.98425 | 0.97080–1.01030 |

All ordinary/scaling throughput intervals cross parity. Shared N256/no-FEC p99
has a repair-relative gain, 1.01669 (1.01103–1.03771); the remaining scaling
p50/p99, process CPU, executable-specific RSS and wire intervals cross parity. Full paired
resources remain in v1-scaling-resources.json. This establishes neither a strict
no-regression bound nor universal performance superiority.

Final OOB SHA-256 is 148dfb3c3ea03934634105ed9a437fc8803621f0e566b171d734589931f66af4.
After both final builds completed, it matches the initial V1 OOB executable.
The final build/source manifests include the expanded public API regression.
Owner/Peer/Encoder remain 848/4960/176 bytes with all 73 original member offsets.
Peer.send is 1220 bytes and Context.seal remains a separate 3212-byte function;
the inline/outlining question remains an optimization lead, not a proven cause.

Host load and process-lifetime setup/drain are recorded by the fixed drivers.
These are scoped comparisons, not isolated steady-state CPU or universal
capacity bounds. Preserve all results and keep the whole goal active. Next
examine already-confirmed ARQ/control sends in negotiated OOB sessions and
separate optional confirmation handling into a cohesive module when useful,
while retaining fresh-pong caching and qualifying the original full gates.
