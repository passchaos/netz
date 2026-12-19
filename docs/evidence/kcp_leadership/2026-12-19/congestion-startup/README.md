# Configurable KCP congestion startup

This change adds the before-first-update `Session.setCongestionStartup` API and endpoint `Options.congestion_startup`. The standard one-packet window/two-packet threshold remains the default. Both established peer roles inherit the policy before timers start. Existing loss recovery and local/remote window limits remain active.

Debug 350 and ReleaseFast/official-C 354 tests pass, including four ARQ startup cases, real authenticated UDP with FEC on/off, and the public example. The full default native scaling matrix has 512 verified transfers/32 paired rows; its throughput and wire intervals all cross parity. Four-profile default 4MiB bulk has 64 verified transfers. All 1152 original peer logs and the actual startup settings are independently checked.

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

The checkpoint verifies 1712 successful transfers: default scaling 512, policy scaling 512, default bulk 64 and the two six-link matrices 312 each. Publication is recorded in `publication.json`; the original premature once-capacity publication attempt remains separate and unchanged. The subsequent verified startup publication includes that function and passes current full KCP/official-reference checks after pull.
