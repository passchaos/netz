# KCP and QUIC at a shared 10 Mbit/s bottleneck

The [contention fixture](../../../../../tools/interop/kcp/contention/README.md)
measures two complete 2 MiB bulk transfers sharing one bidirectional
serializer at RTT 20 ms. Solo transfers use the same relay and wire
profiles. The audit verifies the FIFO queue limit and each UDP
forwarding deadline, plus the four peer checksums and policy receipts
in each mixed trial. All comparisons in this checkpoint use eight
alternating pairs unless stated otherwise.

## Published controller and existing pacing

The fixed native peer is from `2a6dd2307d`. The default startup is 1/2.
Derived pacing is enabled only in the paced rows. The QUIC peer is the
existing fixed one-stream CUBIC+pacing reference.

| Workload | Plain paced / unpaced bulk | FEC paced / unpaced bulk |
|---|---:|---:|
| Solo | 1.196 [1.120, 1.290] | 1.107 [1.028, 1.183] |
| Mixed, near-simultaneous process launch | 1.076 [1.060, 1.102] | 1.071 [1.039, 1.085] |
| Mixed, QUIC process starts 500 ms earlier | 1.127 [1.106, 1.144] | 1.081 [1.049, 1.162] |

With near-simultaneous process launch, the first large KCP forward
record arrives at the relay about 93–94 ms after QUIC and begins
serialization about 101–104 ms after it. With a 500 ms QUIC process
lead, the mixed-row median ingress and serialization offsets are
804–812 ms and 838–845 ms. These offsets include both fixtures' setup
and ready exchange. The shortest overlap is 973 ms in the later-start
baseline suite.

During overlap in the near-simultaneous-launch suite, the serializer is
more than 99.9% busy in the four KCP rows. KCP's forward byte share is
12.1% plain and 14.9% FEC unpaced, and 13.5% plain and 13.6% FEC paced.
Two QUIC flows split 51.0% and 49.0%. The byte share includes headers
and FEC parity. Transfer goodput uses the independently verified
application byte count over each client's own measured transfer.

In the same mixed suites, native compact ACK gap p95 is 89.0 ms plain
and 90.7 ms FEC unpaced at near-simultaneous process launch. Automatic
pacing gives 80.1 ms and 37.2 ms, respectively. At 500 ms competitor
lead, the p95 gaps are 70.7 ms and 63.4 ms unpaced versus 12.8 ms
and 12.7 ms paced. These are medians of the per-trial p95 values.
[Simultaneous-launch audit](shared8-audit.json) · [Late-start audit](incumbent8-audit.json) · [Solo audit](solo8-audit.json)

## Continuing additive growth under queue delay

The candidate stops probing at the first delay threshold crossing and
holds the window for that ACK. On subsequent delayed ACKs it adds
`MSS × MSS / increment` bytes of congestion credit. An increase is
rounded down to its earned segment count. Existing credit on a path
that has drained includes the previous additional `MSS / 16` term.
Fast loss recovery and timeout cuts use the existing paths.

The Debug and ReleaseFast core suites each pass 424 tests and the
authenticated FEC echo. The official C suite passes all four cases.
[Build logs](logs/) · [Source patch](additive-growth.patch)

The first fixed-image comparison covers 144 flows. Peers alternate
baseline and candidate runs for each profile. KCP full-transfer
throughput and forward byte share both improve in all four rows.

| KCP profile | Throughput ratio and 95% interval | Baseline → candidate forward byte share |
|---|---:|---:|
| Plain unpaced | 1.037 [1.012, 1.085] | 11.1% → 22.5% |
| Plain paced | 1.039 [1.017, 1.051] | 13.2% → 20.6% |
| FEC unpaced | 1.052 [1.029, 1.077] | 13.9% → 28.9% |
| FEC paced | 1.034 [1.027, 1.052] | 14.5% → 22.8% |

Each throughput ratio is the median of eight paired ratios with a
paired bootstrap interval. The share columns show the median absolute
share on each side. [Paired audit](additive-shared-0-audit.json)

Starting the KCP process 65 ms earlier compensates for the measured
solo setup difference. The mixed-row medians of first large-datagram
ingress are 1.3–6.7 ms earlier for KCP. The candidate raises forward
wire share in all four profiles, including the second half of overlap.
The KCP plain unpaced share rises from 15.2% to 35.5%, and its second
half rises from 12.4% to 43.1%. The FEC paced share rises from 14.7%
to 25.5%. Full-transfer FEC paced throughput is
`1.093 [1.069, 1.112]`, and plain unpaced is `1.044 [0.996, 1.098]`.
[Aligned-start audit](additive-lead65-audit.json)

With a 500 ms QUIC process lead, the first plain unpaced comparison
has a throughput ratio of `0.944 [0.924, 0.997]`. The other three
throughput intervals cross parity. The four share intervals also
cross parity. A 16-pair repeat of plain unpaced gives throughput
`1.058 [1.017, 1.110]` and forward share `1.062 [0.870, 1.663]`.
[Late-start candidate audit](additive-shared-500-audit.json) · [Repeat](additive-late-repeat16-audit.json)

The initial 224-transfer single-flow matrix has one throughput gain,
one loss and twelve crossing intervals. The gain is 512 KiB FEC at
10 Mbit/s (`1.026 [1.017, 1.045]`). The loss is the ordinary RTT20
plain row (`0.966 [0.924, 0.999]`). At 2 MiB capped plain, the
throughput interval crosses parity and the median retransmission
count changes from 0.5 to 2. Ordinary RTT20 plain and FEC throughput
ratios in the 16-pair repeat are `1.011 [0.989, 1.026]` and
`1.004 [0.976, 1.033]`. [Single-flow audit](additive-bulk-audit.json) · [Repeat](additive-rtt-repeat16-audit.json)

Complete baseline traces and candidate queue receipts are retained in
[pacing and control runs](reference-pacing.tar.gz),
[candidate contention runs](additive-contention.tar.gz) and
[candidate single-flow runs](additive-bulk.tar.gz). The first smoke
run predates compact ACK labeling. Its logs are part of the baseline
archive and are separate from the audited matrix.

## Fixed references and native scaling

The 312-transfer fixed QUIC matrix has ten winning bulk throughput
intervals and two capped losses. At 10 Mbit/s, plain is
`0.842 [0.808, 0.847]` and FEC is `0.762 [0.758, 0.770]` relative to
QUIC. These comparisons use default startup and disabled KCP pacing.
[QUIC audit](additive-quic-audit.json)

The initial 128-transfer native scaling comparison covers one and 256
connections, shared and isolated, with 1024-byte payloads and FEC off
and on. All eight throughput intervals cross parity. N256 isolated
FEC has a median ratio of `0.879 [0.753, 1.099]`. Its 16-pair repeat
gives `0.976 [0.940, 1.047]`. The p99 medians are 16.85 ms baseline
and 18.65 ms candidate. The paired p99 ratio is
`1.045 [0.951, 1.149]`.

The stock kcp-go suite verifies 384 transfers in 32 rows. Native KCP
wins 28 throughput intervals and crosses parity in four. Native/Go
throughput at N256 with FEC and 1024-byte payloads is
`1.557 [1.379, 1.837]` shared and `1.381 [1.270, 1.495]` isolated.
[Reference and native scaling receipts](additive-references.tar.gz)
