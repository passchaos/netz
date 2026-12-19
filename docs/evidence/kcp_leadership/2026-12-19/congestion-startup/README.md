# Configurable KCP congestion startup

This change adds the before-first-update `Session.setCongestionStartup` API and endpoint `Options.congestion_startup`. The standard one-packet window/two-packet threshold remains the default. Both established peer roles inherit the policy before timers start. Existing loss recovery and local/remote window limits remain active.

Final recovery verification passes Debug 351 and ReleaseFast/official-C 355 tests, including five ARQ startup cases, real authenticated UDP with FEC on/off, and the public example. Fast loss from an initial ten-segment window reduces the threshold to five and the window to seven; it does not restore the configured startup window. The full default native scaling matrix has 512 verified transfers/32 paired rows; its throughput and wire intervals all cross parity. Four-profile default 4MiB bulk has 64 verified transfers. All 1152 original default peer logs are independently checked. The final two rebuilt peer executables are byte-identical to the fixed candidate images, as recorded in `recovery-image-verification.json`.

The configuration adds eight bytes to stored Options and sixteen aligned bytes to Owner (848 to 864). Every original member was audited: Peer/Encoder offsets stay fixed; only Owner members after Options move by eight. Peer 4960, Encoder 176, Context 3584, registry Node 64 and Registry 48 stay unchanged. Default scaling retains two p50, one p99, three CPU and eight RSS adverse intervals; these are not suppressed.

## Eight-pair 10/64 transport comparison

The native image is `5c5b100786c8b828cfc20c8c2c22bdf3b6f234bdcbf8aa9f04232cc9efee4b31`. Both native modes enable congestion control. QUIC retains its CUBIC/pacing and AES-128-GCM fixture. Native uses AES-256-GCM and current compact authenticated transport. Every transfer completes its numbered byte/checksum receipt. Rates are median MiB/s, loopback 4MiB and relay 512KiB.

| Link | Native | Native + FEC | QUIC |
|---|---:|---:|---:|
| loopback | 232.358 | 186.820 | 86.729 |
| rtt20 | 3.044 | 3.052 | 3.323 |
| rtt20_loss1 | 1.273 | 2.765 | 1.871 |
| rtt20_rate10 | 0.754 | 0.588 | 1.029 |
| rtt20_burst3 | 1.242 | 2.388 | 1.967 |
| rtt20_reorder5 | 0.331 | 1.646 | 0.268 |

RTT20 reaches 3.04/3.05MiB/s compared with the previous published 1.11/1.07; the current paired QUIC throughput ratios 0.917/0.918 still lose. FEC wins loss1 (1.590, CI 1.189-3.215), burst3 (1.227, 1.119-1.539) and reorder5 (5.861, 5.296-6.274). Rate10 remains a loss (0.732/0.574), while native without FEC loses on loss1/burst3. Absolute rates come from a shared host; source/image differences and tuning accompany every claim.

The 10/128 six-link matrix and its full 512-transfer concurrent policy matrix also complete with zero failures and independent raw-log audits. No tuned startup policy is promoted to the default by this checkpoint. The complete strongest-KCP functionality/performance objective remains active.

## Eight-pair 10/128 comparison

Both startup profiles use the same native image. The second matrix uses CPUs 9/10/11 with observer 12, so per-profile paired QUIC ratios support conclusions; absolute rates across the two CPU sets do not establish a policy ranking.

| Link | Native | Native + FEC | QUIC |
|---|---:|---:|---:|
| loopback | 216.616 | 168.691 | 83.131 |
| rtt20 | 4.051 | 4.040 | 3.332 |
| rtt20_loss1 | 1.563 | 3.493 | 2.022 |
| rtt20_rate10 | 0.755 | 0.579 | 1.031 |
| rtt20_burst3 | 1.198 | 3.524 | 1.959 |
| rtt20_reorder5 | 0.365 | 1.801 | 0.256 |

RTT20 ratios establish wins 1.216 [1.212,1.218] and 1.212 [1.206,1.217]. FEC wins loss1 1.816 [1.514,4.106], burst3 1.804 [1.771,1.974] and reorder5 7.014 [6.244,7.386]. FEC-off loss1 crosses 0.927 [0.827,1.024], burst3 loses and both rate10 rows lose. Every CPU/RSS/wire/tail row remains retained. Policy scaling has throughput 1 win/1 loss/30 crossing, p50 1/3/28, p99 1/2/29, CPU 2/1/29, RSS 0/2/30 and wire 1/1/30. These retained costs and rate10 gaps prevent default promotion.

The first published checkpoint verified 1712 successful transfers: default scaling 512, policy scaling 512, default bulk 64 and the two six-link matrices 312 each. Its publication is recorded in `publication.json`; the original premature once-capacity publication attempt remains separate and unchanged. The subsequent verified startup publication includes that function and passes current full KCP/official-reference checks after pull.

## Complete stock-Go qualification

Both six-link Go matrices complete 416 transfers, eight alternating pairs, with zero failures and independent raw receipt audits. The production runner accepts `--native-startup`, clears inherited startup environment variables, and records the actual startup policy on both native connections. The checker independently reads these receipts and verifies the stock reference policy. Stock Go stays at its standard initial window/threshold 1/2; native is explicitly 10/64 or 10/128. These are configuration comparisons, not matched-startup algorithm comparisons.

All twelve bulk rows establish throughput wins for each native profile. The following paired ratios use 10/128; every interval is a 95% bootstrap interval of paired ratios. Loopback transfers are 4MiB and impaired transfers are 512KiB. The profile runs use different CPU sets, so their absolute rates do not establish a ranking between startup policies.

| Link | Native / Go throughput | Native + FEC / Go + FEC throughput |
|---|---:|---:|
| loopback | 1.898 [1.007, 4.379] | 1.898 [1.871, 1.907] |
| rtt20 | 3.670 [3.657, 3.695] | 3.656 [3.532, 3.683] |
| rtt20_loss1 | 2.356 [1.312, 3.040] | 4.371 [3.631, 4.813] |
| rtt20_rate10 | 1.070 [1.068, 1.073] | 1.065 [1.005, 1.104] |
| rtt20_burst3 | 1.716 [1.130, 1.903] | 4.180 [3.989, 4.483] |
| rtt20_reorder5 | 1.274 [1.095, 1.630] | 6.232 [5.625, 6.798] |

10/64 RTT20 ratios are 2.777 [2.737, 2.797] without FEC and 2.774 [2.755, 2.793] with FEC. Each profile has 26/26 CPU and executable-verified RSS wins, plus p50 10 wins/4 crossing. 10/64 p99 has 6 wins/1 loss/7 crossing; 10/128 has 3 wins/1 loss/10 crossing. Both retain fourteen wire losses. Their RTT20 FEC bulk wire ratios are 0.99944 and 0.99969; rate10 bulk wire is about 0.90. The existing FEC-off overhead remains visible.

The original Go p99 losses are RTT20 plain echo with 10/64 and rate10 plain echo with 10/128. Separate sixteen-pair followups complete 32 transfers each: p99 ratios now cross at 1.022 [0.989, 1.040] and 1.017 [0.986, 1.081], while both keep CPU/RSS wins and wire losses. All primary measurements remain retained.

## Resource and default-policy limits

The independent `quic_resource_audit.py` reconstructs every metric from the original peer receipts and process samples and compares all medians, ratios and intervals with the saved summaries. QUIC 10/64 has bulk throughput 6 wins/6 losses; 10/128 has 8 wins/3 losses/1 crossing. Both profiles retain 26/26 wire and RSS losses and ten echo CPU losses, while bulk CPU has twelve wins and echo CPU four wins. Rate10 echo p50 retains two small adverse intervals per profile; neither profile has a p99 loss against QUIC. Native uses AES-256-GCM versus the fixture's AES-128-GCM and has different authenticated framing, so these fixture results do not isolate encryption or pacing alone.

The earlier empty QUIC resource outputs are preserved in `invalid-resource-attempts/`; the sampling module was invoked as if it were a CLI and produced no JSON. Original process samples and transfers were unaffected. The source checker also rejected a later audit when independent uncommitted pacing work changed the working tree after this build. `source-audit-rejection.json` retains that rejection. The exact published startup revision `696c03126ca6fc2f1d8674ee95f1a327126eeb61` matches every recorded production source hash; both QUIC matrices now resolve that immutable revision through `source-revisions.json` and pass the unchanged strict checker. The early manifest's incomplete patch remains preserved rather than rewritten.

Default scaling's selected p50/p99/CPU primary losses all cross in 128 additional transfers: N1/FEC64 shared/isolated, N8/FEC64 isolated and N256/plain1024 isolated. Small RSS costs remain at N1/FEC64 isolated (ratio 0.99811) and N8/FEC64 isolated (0.99865). Stored configuration growth remains recorded independently. Default 4MiB bulk has one throughput win and three crossing, with all CPU/RSS/wire intervals crossing.

10/128 scaling's five selected cases complete another 160 transfers. Every throughput and p99 interval crosses. The selected CPU loss at N64/plain1024 isolated becomes a win, 1.011 [1.004, 1.078]. Two p50 costs persist: N1/plain64 isolated 0.98427 [0.97361, 0.98873] and N1/FEC64 shared 0.98693 [0.98229, 0.99905]. N256/FEC64 shared p50 crosses. N1/plain64 isolated also retains a small RSS loss. These costs, QUIC rate10 throughput and wire/resource gaps prevent default promotion.

Final qualification contains 2896 successful transfers: 2544 in the seven full primary matrices and 352 in the ten targeted followup stages. Every original failed, slow, incomplete and superseded record stays available; committed and staged Go partial prefixes are copied into `retained-incomplete-records/`. Targeted followups supplement the full matrices and do not replace them. The complete strongest-KCP goal remains active, including matched-startup reference comparison, pacing/bottleneck adaptation and all original security, lifecycle, parser, resource and current-platform gates in `ACCEPTANCE.md`.

The followup is published as `4012ad9e8a4b4e10bbe47c94cd27b432161385a1`. A clean isolated checkout pulled the remote branch without conflicts, reran Debug351/public authenticated FEC echo, ReleaseFast/official-C355, four receipt validation tests and all seventeen benchmark audits, and pushed the verified commit. The remote SHA was then checked directly. `followup-publication.json` records the completed functional sequence and hashes every post-pull gate and Git receipt; separate ongoing pacing changes remain outside this fixed-image qualification.
