# Delay-based slow-start exit qualification

Congestion-controlled slow start now exits into additive avoidance when
sustained queue delay is observed: with a sampled nonzero minimum RTT and
smoothed RTT above `minimum_rtt + max(4 ms, minimum_rtt)`, `grow` records
`ssthresh = cwnd`, disables probing, resets the additive increment to
`cwnd * mss` and keeps the current window instead of growing another segment.
This prevents large configured slow-start windows (for example 10/128 with
derived pacing) from overshooting drop-tail bottlenecks and entering loss
recovery; the standard 1/2 startup still finishes slow start on the first ACK,
so its behavior, wire format, profiles and hot layouts are unchanged.

## Functional verification

`logs/debug.log` records Debug `test-kcp` 417/417 (416 prior tests plus one new
slow-start delay-exit unit test) and the public authenticated FEC echo example.
`logs/release.log` records ReleaseFast/official-C 421/421 (417 `test-kcp` plus
4 official C `interop-kcp` tests) and all peer builds;
`logs/public-echo-release.log` records the ReleaseFast public echo example. The
frozen production image is
`aabcc987ed7fc9666d35d11ceb208af0604cf7b66692ece4e5c734b491b7c4c0`, the scaling
image is `26db5c6f6c2495feb3bd5e6465944fe928a4041c6e0398458b5b40655c8c9305`, and
the fixed QUIC benchmark image is
`44c6520632788faf8828b85d95ef1e7315c533bbed2e320b6ed3883f77d4bb53`.
`layout.log` and `layout-audit.json` confirm all audited hot types remain
byte-layout identical: Peer 4992, Owner 880, Encoder 184, Context 3584, waiter
Node 64 and Registry 48.

## Performance qualification

All runs used the shared ARM64 host at load 26-36. Independent checkers passed
with zero failures: paired impaired-link old/new comparison 160 trials,
QUIC auto pacing 312 transfers/26 rows and QUIC 1.25 MB/s cap pacing 312
transfers/26 rows.

### Paired old-versus-new impaired links (startup 10/128, derived pacing)

The baseline is the previous pacing-hot production image and the candidate is
the slow-start-exit image; both use startup 10/128 and derived pacing on CPUs
12/13 with 8 alternating pairs across five conditions and both congestion
protocols (160 trials, load 27-33).

| Condition | Protocol | Throughput ratio | Wins | Retx old -> new | Wire old -> new | CPU s old -> new | RSS KiB old -> new |
|---|---|---:|---:|---:|---:|---:|---:|
| rtt20_rate10 | native_cc | 1.034 [1.028, 1.040] | 8/8 | 15.0 -> 0.0 | 1.132 -> 1.095 | 0.0335 -> 0.0295 | 8300 -> 8152 |
| rtt20_rate10 | native_fec_cc | 1.448 [1.092, 2.099] | 8/8 | 28.5 -> 0.0 | 1.346 -> 1.187 | 0.0291 -> 0.0246 | 8394 -> 8196 |
| rtt20 | native_cc | 1.006 [0.987, 1.033] | 5/8 | 0.0 -> 0.0 | 1.087 -> 1.087 | 0.0194 -> 0.0195 | 8240 -> 8228 |
| rtt20 | native_fec_cc | 0.988 [0.977, 1.008] | 2/8 | 0.0 -> 0.0 | 1.172 -> 1.172 | 0.0207 -> 0.0208 | 8238 -> 8244 |
| rtt20_loss1 | native_cc | 0.997 [0.983, 1.007] | 4/8 | 6.5 -> 6.0 | 1.103 -> 1.101 | 0.0214 -> 0.0208 | 8348 -> 8346 |
| rtt20_loss1 | native_fec_cc | 1.015 [1.004, 1.139] | 7/8 | 4.0 -> 4.0 | 1.232 -> 1.242 | 0.0237 -> 0.0247 | 8424 -> 8430 |
| rtt20_burst3 | native_cc | 0.996 [0.940, 1.037] | 3/8 | 20.0 -> 20.5 | 1.135 -> 1.135 | 0.0218 -> 0.0219 | 8380 -> 8380 |
| rtt20_burst3 | native_fec_cc | 1.020 [0.965, 1.055] | 6/8 | 7.5 -> 6.5 | 1.353 -> 1.340 | 0.0224 -> 0.0218 | 8508 -> 8492 |
| rtt20_reorder5 | native_cc | 0.912 [0.774, 1.402] | 3/8 | 86.5 -> 89.5 | 1.310 -> 1.319 | 0.0265 -> 0.0286 | 8116 -> 8110 |
| rtt20_reorder5 | native_fec_cc | 1.032 [0.945, 1.139] | 5/8 | 0.5 -> 0.5 | 1.429 -> 1.426 | 0.0250 -> 0.0248 | 8206 -> 8216 |

Rate10 plain and FEC are both proven 8/8 wins with zero retransmissions and
lower wire/CPU/RSS; loss1 FEC is a small 7/8 win. All other rows cross parity;
the retained costs are rtt20 FEC median 0.988, reorder5 plain 0.912 with
slightly higher retransmissions, and no other proven loss.

### QUIC auto and 1.25 MB/s cap pacing

Both QUIC stages use explicit startup 10/128 with the new fixed images and
independent checkers (`quic-auto`, `quic-cap1250000`; load 28-33). Automatic
pacing bulk is 9 proven wins, 1 crossing and 2 losses: loopback 3.345x/3.950x
(plain/FEC), RTT20 1.215x/1.240x, burst3 plain 0.997 [0.821, 1.671] crossing
and FEC 1.547x, loss1 plain 1.452x (7/8) and FEC 1.764x (7/8), reorder5
3.560x/6.532x, with rate10 plain 0.985 [0.978, 0.993] and FEC 0.922
[0.916, 0.927] remaining losses. Compared with the previous pacing-hot
checkpoint, rate10 improves from 0.954/0.797, burst3 plain from 0.934 to 0.997
and loss1 plain/FEC from crossing/win to proven wins. Auto CPU is 16 wins/10
losses across 26 rows, p50 7/0/7, p99 4/0/10, with all 26 RSS and wire rows
unfavorable versus QUIC (wire 1.068-1.343 versus QUIC 1.057-1.094; rate10
plain 1.095 versus 1.056 and FEC 1.185 versus 1.056). The opt-in 1.25 MB/s cap
bulk is 2 wins/2 crossings/8 losses (reorder5 3.855x/3.813x wins, RTT20
0.362x/0.351x, rate10 0.987x/0.941x, loopback 0.020x, loss1 crossings), CPU
4 wins/16 losses/6 crossing, and all 26 RSS/wire rows unfavorable; the cap
remains opt-in.

## Retained costs and next steps

Retained costs: default 1/2 startup with pacing disabled is unchanged and keeps
the QUIC rate10 plain/FEC gap (the new exit does not trigger before its first
ACK finishes slow start); rate10 plain/FEC remain below QUIC because wire
overhead is 1.095/1.185 versus 1.056, driven by the compact crypto/KCP header
and clean partial-group FEC parity; burst3 plain crosses parity; reorder5 plain
retains retransmissions/tail variance; cap pacing retains its high-capacity
throughput and CPU costs; all QUIC RSS/wire rows and enabled-pacing CPU/tail
remain open. Next reduce wire/header overhead (plain echo wire and FEC partial
parity), close the remaining default-startup rate10 gap, continue enabled
pacing CPU/tail, broader FEC service/loss and lifecycle/platform/security
gates in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) and
[CONGESTION.md](../../../../kcp/CONGESTION.md).

## Publication verification

The checkpoint commit `9b732519ab` was pulled (already up to date), reverified
after pull with Debug 417/417 plus the public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 421/421
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`) and all three result
checkers (`postpull-impaired-check.log`, `postpull-quic-auto-check.log`,
`postpull-quic-cap-check.log`), then pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
