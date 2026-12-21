# Startup pacing feedback and bounded-rate experiments

The synchronized sender traces confirm that a queue-free RTT can keep
congestion probing active while the forward FIFO is already filling. A
rate-doubling boundary alone does not fix that feedback: both candidates
were withdrawn. The second candidate loses significantly on all four
duplex throughput rows, with more retries, wire bytes and CPU time.
The complete industry-leading KCP objective remains open.

## Fixed peers and workload

The source baseline is `d773e83bd2c549403aed654170edad0ad423726d`.
Every current KCP source hash matches the previously frozen ReleaseFast
peer from `a07465982d`, whose binary SHA-256 is
`f418715d7bafe0fec685ba8634c0ab1560b448d6c72b2dec81a8dc5329699bea`.
The redundant baseline rebuild was stopped after verifying that existing
image. Its exit status and reason are retained in `logs/base-build.status.json`.
The fixed QUIC peer is from `a4ab2515dd83b087ce669c4d2910ef91efdc99e6`,
with SHA-256 `44c6520632788faf8828b85d95ef1e7315c533bbed2e320b6ed3883f77d4bb53`.
All manifests retain source hashes, compiler mode, patches and image hashes.

The real UDP fixture uses 32 KiB application writes, authenticated KCP,
FEC off or default 10+3, and enabled derived pacing with the usual ten-MTU
burst. Each direction has 10 ms propagation. The shared FIFO provides
10 Mbit/s aggregate serialization; duplex gives each direction a separate
10 Mbit/s serializer. Both layouts share an 80 KiB admission limit.
The controller uses CPU 2, client/server CPUs 4/5 and relay CPU 6.
Other work on this host limits absolute-capacity claims. The 512 KiB and
2 MiB qualification cases each use eight alternating rounds, including
a fixed QUIC control. Full client/server receipts, checksums, CPU/RSS,
image identity and relay admission/serialization are independently audited.

## Synchronized startup evidence

Two Debug repetitions per KCP profile/layout buffer sender samples until
deinitialization, outside the measured completion interval. Samples include
the window, base/smoothed RTT, derived/actual rates, pacing queue, send sequence
range and retries. `inspect_trace.py` joins their monotonic clock to relay
ingress, checks every rate-update sample against the original rate formula,
and reports ten-millisecond bins through 140 ms plus the interval around the
first drop. `--samples` exports individual samples through 160 ms and around
the first drop; every original sample remains in the archived peer log.
No trace buffer overflow occurred.

On duplex, the measured peak derived rates in the first 120 ms are
31.7–40.0 Mbit/s plain and 34.1–34.3 Mbit/s FEC. The first plain trace reaches
a window of 71 by the end of the 90–100 ms bin, while probing remains active.
Its first drop is at 100.38 ms. Smoothed RTT reaches 30 ms and probing stops
only after that queue has filled. The other plain trace has a smaller
startup window and its first drop occurs later, at 824.89 ms.
Both FEC traces also preserve their later drops and exact states.
The shared traces stop at windows of 36–41 by the end of the 100–120 ms
interval and record zero admission drops.

The separate fixed ReleaseFast duplex control reproduces the startup loss:
both plain trials drop, first at a median 99.22 ms, after a median
25.86 Mbit/s of ingress in the preceding 20 ms. Both FEC control trials
have zero drops. These two-repetition traces diagnose the mechanism;
they do not establish a throughput win.
[Shared samples](trace-shared.json) · [Duplex samples](trace-duplex.json) ·
[Fixed control audit](published-duplex-audit.json)

## Rejected candidates

The first candidate limits growth to one doubling per minimum RTT and
holds the rate when smoothed RTT exceeds the base RTT by 10% (at least
1 ms). It passes 429 Debug and 433 ReleaseFast/official C tests.
Its Debug duplex screen completes five trials, but the first plain candidate
exceeds the fixture's 120-second deadline. One later trial is interrupted
and one never starts. The suite is stopped with SIGTERM after the recorded
failure; all partial receipts and peer logs are retained. Its two completed
FEC candidates take 3.48/2.06 seconds versus 1.86/1.85 seconds for their
ReleaseFast controls. Different compiler modes make this a diagnostic
screen, not an optimization qualification. Local pacing admission can
contribute to the RTT signal; its role in this failure remains to be measured.
[First-candidate status](ramp-debug-screen.status.json) ·
[Source manifest](ramp-debug.manifest.json)

The second candidate removes the RTT hold and retains one rate doubling
per base RTT, immediate rate reductions and no idle catch-up credit.
Its fixed ReleaseFast image is
`fb8d470a647c9dd97069a66f3a2eb5373e4c96232b1b97ea0a57e17242c95edd`.
All 160 transfers complete. Ratios below are candidate/baseline medians
with paired bootstrap 95% intervals; CPU and wire columns are also paired
median ratios. Retry columns give separate medians.

| Layout | Bytes | Profile | Goodput ratio (95% CI) | CPU ratio | Wire ratio | Retries, baseline → candidate |
|---|---:|---|---:|---:|---:|---:|
| Shared | 524288 | Plain | 1.004 [0.998, 1.008] | 0.969 | 1.000 | 0 → 0 |
| Shared | 524288 | FEC | 1.010 [1.006, 1.015] | 1.003 | 1.007 | 0 → 0 |
| Duplex | 524288 | Plain | 0.434 [0.309, 0.801] | 1.226 | 1.102 | 7.5 → 51 |
| Duplex | 524288 | FEC | 0.442 [0.396, 0.932] | 1.303 | 1.084 | 0.5 → 25 |
| Shared | 2097152 | Plain | 1.001 [0.998, 1.005] | 1.009 | 1.000 | 0 → 0 |
| Shared | 2097152 | FEC | 1.002 [0.998, 1.003] | 0.976 | 1.001 | 0 → 0 |
| Duplex | 2097152 | Plain | 0.713 [0.591, 0.917] | 1.084 | 1.026 | 2 → 48.5 |
| Duplex | 2097152 | FEC | 0.694 [0.666, 0.810] | 1.076 | 1.023 | 2 → 35.5 |

The shared short FEC gain also costs additional wire bytes. Both shared
long intervals cross parity. All four duplex CPU/wire intervals are above
parity, alongside the throughput losses. The candidate is withdrawn.
The unchanged paced baseline's 2 MiB goodput relative to fixed QUIC remains
0.966 plain / 0.948 FEC on shared, and 0.955 / 0.933 on duplex.
[Complete paired intervals, phases and resource counts](paired-summary.json) ·
[Candidate source manifest](ramp-v2.manifest.json)

The second candidate's initial Debug run fails the existing default-FEC
service assertion (`expected 10, found 20` data records). That test disables
pacing. The same cached full suite passes 429/429 on repeat, and both logs
are retained. After withdrawing both candidates, the current implementation
passes 427/427 Debug tests, the relay's five tests and formatting checks.
No default-FEC assertion was relaxed.

## Replay and next work

`raw-results.tar.gz` contains the fixed control, both diagnostic trace
matrices, every first-candidate partial attempt and all four final cases.
Extract it to a temporary directory and run:

```sh
evidence=docs/evidence/kcp_leadership/2026-12-21/startup-rate
python3 -B "$evidence/replay.py" "$extracted/startup-rate"
```

Replay verifies the original image hashes against the retained local peer
files, checks all raw receipts and reproduces the saved JSON reports exactly.
`run_suite.py` reruns the qualification with explicit fixed native/candidate/
QUIC paths. The `trace.patch.gz` plus `trace.zig`, and each candidate manifest's
`runtime_patch`/`new_sources`, preserve the withdrawn implementations.
`build-and-launch-logs.tar.gz` preserves the exact build/launch log bytes;
the readable copies under `logs/` remove only trailing blank lines.

Before another startup-rate policy, measure reservation and actual bucket
credits/clocks, queued ready times and ARQ timestamps versus actual departure
around rate changes and the first retry. Distinguish forward queue delay from
local admission delay, and test both layouts and transfer sizes. A smaller
nominal rate has not proved that actual bursts or recovery improve. Default
rate10 parity, enabled-pacing service/CPU/tails and every remaining gate in
`docs/kcp/ACCEPTANCE.md` remain open.
