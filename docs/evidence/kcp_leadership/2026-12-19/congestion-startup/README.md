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

Full policy 10/128 and concurrent policy qualification remain running until their receipts complete. No tuned startup policy is promoted to the default by this checkpoint. The complete strongest-KCP functionality/performance objective remains active.
