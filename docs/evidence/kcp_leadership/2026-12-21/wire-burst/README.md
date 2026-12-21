# Narrow paced wire bursts and startup overload

The prototype reserves space for a full FEC emission independently of
the packet burst in the reservation and actual-send clocks. Pending
parity is admitted before ARQ computes the new data packet's departure
estimate. A reserved encoder call can queue its systematic and parity
records over multiple wire intervals. Unprotected ACKs bypass the data
budget. The one-MTU regression completes an encrypted FEC transfer with
a 2 ms admission horizon at 64,000 bytes/s and zero timeout retries.
The focused tests also verify full reservation, exact deadlines, key
updates and wire accounting. The archived Debug build passes 429 tests,
and the ReleaseFast build passes 433 tests including official C interop.

Every pair uses the same fixed ReleaseFast native binary, changing the
wire burst from the existing ten MTUs to two or six. The normal
window/RTT rate calculation applies in both arms. The separate fixed
QUIC image runs as a control in every solo round. Transfers use 32 KiB
writes, an 80 KiB admission queue, RTT 20 ms and a 10 Mbit/s forward
serializer. The duplex relay has a separate 10 Mbit/s reverse serializer.
The build and raw trial receipts are retained.
[Source patch](candidate.patch.gz) · [Native manifest](peer.manifest.json) · [Raw receipts](raw-results.tar.gz)

## Derived-rate pacing

Two-MTU pacing was screened with eight alternating pairs for each
payload size and layout. These are candidate/baseline goodput ratios
with bootstrap 95% intervals.

| Payload and layout | Plain | FEC |
|---|---:|---:|
| 512 KiB shared | 1.015 [1.009, 1.016] | 1.008 [1.002, 1.017] |
| 2 MiB shared | 1.004 [1.002, 1.004] | 1.002 [0.999, 1.004] |
| 512 KiB duplex | 0.600 [0.528, 0.995] | 0.696 [0.672, 0.786] |
| 2 MiB duplex | 0.795 [0.748, 0.841] | 0.897 [0.880, 0.976] |

On the shared 2 MiB link, the later p95 ingress count in a trailing 1 ms
window falls from 7.5 to 3 plain and from 8.5 to 3 FEC. Plain compact
ACK wait p95 increases from 30.5 to 33.6 ms. FEC's paired interval
crosses zero change. Paired CPU costs rise 25% plain and 11% FEC.

With separate reverse serialization and 2 MiB, the candidate's first
forward drops occur around 102 ms plain and 96 ms FEC. Median forward
ingress in the prior 20 ms is 31.7 and 32.0 Mbit/s respectively.
Both profiles drop forward datagrams in all eight narrow-burst rounds.
The corresponding candidate retransmission medians are 32 and 19,
up from 6.5 and 0. The relay sees sustained excess ingress before the
queue drops packets despite the smaller individual wire bursts.

Six MTUs recovers most duplex plain goodput with a crossing interval
and increases its retry median from 10 to 20. Duplex FEC still loses
goodput at `0.9828 [0.8578, 0.9997]`, with retries rising from 1 to
16.5 at the median. Shared FEC gains 0.4% goodput. Its later ACK wait
interval crosses zero change.
[Paired reports](paired-summary.json) · [Pre-drop ingress replay](overflow.json)

## Ceiling set to physical service rate

An additional control caps both arms at 1,250,000 bytes/s, holding
the 10 Mbit/s ceiling while changing the wire burst. The duplex
2 MiB trials have zero admission drops and retries in both profiles.
Two MTUs still loses goodput on duplex, at `0.982 [0.974, 0.988]`
plain and `0.979 [0.975, 0.991]` FEC.

Shared-link goodput intervals cross parity. The plain later compact
ACK wait p95 falls from 29.4 to 12.6 ms, with a paired change of
`−18.5 [−22.9, −9.5] ms`. The FEC interval crosses zero change.
Shared CPU time increases to `1.290 [1.232, 1.547]` plain and
`1.309 [1.087, 1.680]` FEC. Across all solo cases the independent
checker validates 320 transfers, both pacing receipts, link timing,
fixed binaries and matched payload checksums.
[Ceiling rows](paired-summary.json)

## Real forward loss

The last 32 transfers use derived pacing and drop large forward
datagrams for 100 ms after the 320th large data arrival. Two MTUs
improves FEC goodput at `1.164 [1.126, 1.175]` and reduces total FEC
wire bytes at `0.983 [0.982, 0.986]`. FEC retry medians rise from
43.5 to 51.5. Plain goodput drops to `0.865 [0.835, 0.874]`, with
retry medians rising from 56 to 62.5. Every trial verifies actual
discards, retries and the completed 2 MiB checksum. This experiment
changes both the burst and FEC reservation path for the FEC profile.
The isolated FEC contribution remains unknown.
[Outage audit](outage-audit.json) · [Original outage trial records](raw-results.tar.gz)

The runtime candidate was withdrawn. The shared ACK improvement at
a known ceiling has a substantial CPU cost, and the derived-rate
duplex and plain outage regressions prevent moving it forward.

## Reproduce

Extract the raw receipts and replay with the frozen binary paths
supplied in the records. The replay builds a temporary snapshot of the
candidate's Python fixtures and compares the audited output byte for
byte. It leaves the checked-out production code intact.

```sh
probe=docs/evidence/kcp_leadership/2026-12-21/wire-burst
receipts=$(mktemp -d)
tar -xzf "$probe/raw-results.tar.gz" -C "$receipts"
python3 -B "$probe/replay.py" "$receipts"
```

To build the native image in an isolated checkout, apply
`candidate.patch.gz` to `f0c697fd47` and use
`zig build build-kcp-native-peer -Doptimize=ReleaseFast`. The solo driver
is `tools/interop/kcp/contention/run.py` with the same native image as
the positional native and `--candidate` paths, and
`--candidate-wire-burst` set to 2 or 6. For the outage use
`compare_impaired.py --wire-burst 2 --forward-outage`. Run each solo
case with controller CPU 2 and workers 4/5/7/8/6, and the outage with
controller CPU 2 and workers 4/5/6. The raw logs and matrix metadata
carry the case options.
