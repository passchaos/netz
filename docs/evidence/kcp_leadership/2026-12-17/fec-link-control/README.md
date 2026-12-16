# ACK-aware FEC parity and receiver storage

The starting checkpoint is `eb6bf5873c3cabf6dfd17f8d6111c7419484eb36`.
Its actual default 5/100/1/0 FEC policy is separately compared with clean pinned
kcp-go `f7d332cad5a5abc5ded9bc02f89f81803ffff866`: 144 independently checked
transfers and no failures. Earlier complete service matrices used explicit
500/500/10/500 and do not qualify the default. Loopback bulk and echo beat Go;
impaired bulk confidence intervals cross parity. RTT20 64-byte native echo
still sends about 22.3 UDP bytes per application byte versus Go's 8.9-9.4.
That remains a gap in the original strongest-KCP objective.

## Rejected first candidate

V1 omitted every not-yet-generated parity record after authenticated cumulative
ARQ progress proved that all PUSH records in a group were delivered. Its source
patch, complete new source files, fixed executable manifests and all raw attempts
are preserved. All 512 transfers independently passed: 144 starting-checkpoint
versus Go, 144 V1 versus Go, 32 matched periodic echo, 64 matched native bulk,
and 128 matched concurrent transfers.

Periodic 10 ms echo reduced UDP bytes by about 66% for 64-byte payloads and 74%
for 1024-byte payloads. Process-lifetime CPU ratios were 1.20991
(1.00845-1.36273) and 1.22606 (1.13632-1.40613), with both latency intervals
crossing parity. These positive measurements do not qualify V1: omitting all
parity prevented the receiver from learning the real size of a partial group.
It retained already-delivered storage until expiry or other group pressure.

Concurrent FEC RSS baseline/candidate ratios were 0.64594
(0.64314-0.65410) for shared N64, 0.83836 (0.82795-0.85694) for isolated N64,
0.88943 (0.88089-0.89229) for shared N256, and 0.78787
(0.78076-0.78946) for isolated N256. V1 is rejected for this memory cost.
`v1-summary.json`, `scaling-resources.json` and every source/raw sample retain
both its gains and losses.

## Second candidate

V2 retains exactly one standard coded parity for a wholly acknowledged PUSH-only
group. This parity announces the group's actual data count so the receiver can
compact delivered storage. Groups with unacknowledged data, unknown/malformed
records or controls retain configured redundancy. Raw FEC callers retain their
original behavior, including a group started before tracking is enabled.
Once coding starts, its selected parity limit is retained across output failure;
later ACKs cannot retire the remaining selected outputs. Packet format, group
identity and systematic-data emission timing remain unchanged.

Runtime initializes tracking before the first PUSH and updates it only after
authenticated, completely validated `Session.inputAt` succeeds. Direct and
FEC-recovered ARQ use the same path. Serial-number comparisons handle wrap and
ignore backward progress. State uses the existing byte-aligned encoder output
frame tail, with no new Peer/Owner member or per-group allocation.

Tests exercise serial wrap, backward ACKs, mid-group tracking activation,
PUSH-only proof, unknown/control records, retained coded-output retries and
parity-only recovery in the next unacknowledged group. A receiver test proves
retained_bytes is positive after the systematic record and zero after the single
finalizing parity, with exactly one delivery. The real UDP timer test requires
exact reliable receipt and two FEC records, compared with three originally.
The original test's incorrect one-poll assumption, the corrected failing baseline
and the first alignment compile failure remain in `logs/`.

Final V2 passes 225 Debug tests, 225 ReleaseFast KCP plus four official-C tests
(229 total), both optimized peer builds and public authenticated FEC echo. The
intermediate preenable manifests remain separate. Actual DWARF confirms unchanged
Owner/Peer/Encoder sizes 848/4960/176 and all their original member offsets.
ACK State is 20 bytes and the complete policy tail is 40 bytes, compared with
16 originally: 24 additional allocated bytes per FEC encoder, no per-group
allocation. `v2-layout.json` and `v2-state-layout.json` preserve the final
executable hash and measurements. All 32 final periodic transfers independently pass. Paired UDP-byte ratios
are 1.79380 (1.78965-1.79380) for 64 bytes and 1.96670
(1.95881-1.96742) for 1024 bytes, about 44% and 49% fewer UDP bytes.
Process-lifetime CPU ratios are 1.12369 (0.98055-1.21872) and 1.06046
(0.96359-1.26048); neither establishes a CPU gain. Both p50/p99 intervals
also cross parity, including unfavorable raw medians. RSS ratios are 1.00106
(1.00000-1.00159) and 1.00000 (0.99947-1.00053). All 128 final concurrent transfers and the independent qualification/resource
checks pass. The four FEC RSS ratios are 0.99973 (0.99790-1.00505) shared N64,
0.99729 (0.99078-1.00145) isolated N64, 0.99745 (0.96197-1.00062) shared N256
and 0.99894 (0.99724-1.00539) isolated N256. The V1 retention growth is removed;
small measured costs and uncertainty remain. FEC-off isolated N64 has a small
RSS cost: ratio 0.99889 (0.99691-0.99978), 18048 versus 18080 KiB medians.
No strict all-resource no-regression claim is made.

FEC isolated N64/N256 throughput ratios are 1.08142 (1.05103-1.10644) and
1.13989 (1.09505-1.23115). Their process-lifetime CPU ratios are 1.07847
(1.04014-1.10009) and 1.12936 (1.08528-1.22371); p99 ratios are 1.10111
(1.00239-1.11735) and 1.02573 (1.00994-1.04973). FEC shared N64/N256 and
all FEC-off throughput intervals cross parity. Shared N256 FEC wire ratio
also crosses parity. All other resource intervals and unfavorable rows are
preserved in `v2-scaling-resources.json`. All 64 matched native 4 MiB bulk transfers and the independent receipt/resource
checker pass. The four throughput ratios are 1.01646 (0.97422-1.11279)
without FEC/with congestion, 0.99381 (0.98977-1.00335) with FEC/congestion,
1.00259 (0.98191-1.02363) with immediate FEC and 0.98669
(0.97052-1.01173) immediate without FEC. Every interval crosses parity;
there is no proven ordinary-bulk throughput gain or strict regression bound.
The paired CPU/wire and GNU time RSS intervals are preserved in
`v2-bulk-resources.json`, with V1 recomputed in `v1-bulk-resources.json`.
Ordinary bulk RSS uses GNU time maximum RSS, unlike the executable-sampled
periodic/concurrent RSS; it does not establish the original exact-memory gate.
The final actual-default stock-Go matrix independently passes all 144 transfers.
Loopback throughput/echo paired ratios are 1.84005 (1.78234-1.93294),
1.86891 (1.83697-1.88799) for 64-byte echo and 2.02396
(1.98017-2.11495) for 1024-byte echo. Impaired bulk ratios remain uncertain:
0.99685 (0.89171-1.13957) for 1% loss, 0.96947 (0.90411-1.00406)
for rate cap and 0.97747 (0.82725-1.06939) for burst loss. Native RTT20
64-byte echo wire cost remains 22.28-22.32 bytes per application byte versus
Go 8.91-9.39. Separate baseline/V1/V2 Go matrices do not establish native
before/after intervals. All primary transfers succeed; gains, unfavorable
medians, costs and uncertainty remain in `v2-summary.json`.

Final V2 contributes 368 independently checked transfers (32 periodic, 128
concurrent, 64 native bulk, 144 stock Go), zero failures. Together with the
512 V1/starting-checkpoint transfers, all 880 are preserved. This saves an
ACK-aware FEC checkpoint with qualified sparse-wire and isolated-concurrent
gains; it does not qualify the full industry-leadership objective.

## Workload and provenance

`NETZ_KCP_ECHO_INTERVAL_MS=10` provides 100 Hz reliable echo with 100 measured
requests and 10 warmups. The client polls its owned protocol timers between
measured responses; the interval is outside response latency. The server's read
also runs its timers. The fixed starting-checkpoint and candidate use identical
workload/build/dependency sources. `periodic.py --check` rereads actual interval
records, reliable-mode flags, byte checksums and completed executable-specific
CPU/RSS. This periodic test complements unpaced, impaired-link, bulk, concurrent
and external-reference comparisons.

`commands.json` records exact commands and environments. Final V2 comparisons
retain eight alternating pairs, both periodic payloads, four bulk link conditions,
N64/N256 shared/isolated instances with FEC off/on, and clean stock Go under the
actual default. Independent checkers validate completed coverage, raw receipts,
resource records and recomputed intervals. Every negative and partial attempt is
retained; separate Go matrices are not a native before/after confidence interval.

The whole strongest-KCP objective stays active. Default notification costs,
impaired-link FEC wire efficiency, complete lifecycle/security/resource/service
and reference gates, adaptive policy and pacing remain open. This checkpoint
cannot establish industry leadership.
