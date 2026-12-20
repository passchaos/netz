# Negotiated compact ACK records

The previous 10 Mbit/s bulk comparison recorded a server-side median of
399.5 UDP datagrams and 23,944 bytes for plain KCP, and 427.5 datagrams
and 25,336 bytes with FEC. The corresponding QUIC median was 14,564
bytes in 439 datagrams. The relay trace also showed unused serialization
time after the congestion window had opened.

An eligible standalone ACK record shares one 16-bit receive window.
Each entry carries the original 32-bit timestamp and sequence number.
The receive cursor is the sequence plus one in serial-number arithmetic.
One ACK uses 10 plaintext bytes instead of 24. A record with 64 entries
uses 514 bytes instead of 1,536. ACKs with a different cursor, a different
window, explicit FEC protection or a mixed data record use the original
record format. Both record types feed the same ARQ parser.

After compact-header admission, the server sends a separate
authenticated capability offer. A new client can compact ACKs after the
offer and sends an authenticated reply to enable compression in the
other direction. The original confirmation establishes the connection.
Legacy peers and a lost confirmation use the original ACK format in
the affected direction.

The first build stored the negotiation flags on the connection object.
DWARF found reordered fields in that build. The final variant stores
two bits in the packet-buffer metadata, which is copied during an
allocating MTU change. The parser and receive-window control tests
explicitly finish negotiation before measuring their isolated packets.
[Initial layout and build](initial-layout.json)

## Wire smoke

The pre-layout Debug candidate emitted 369 compact server records
containing 431 ACKs in the plain capped-link smoke. The FEC candidate
emitted 394 server records containing 435 ACKs. The ReleaseFast
baseline and Debug candidate completed the same payloads. Server bytes
were 23,989 and 17,047 plain, and 24,300 and 18,686 FEC.
[Smoke receipts](smoke-results.tar.gz)

## Fixed ReleaseFast pairs

The baseline images come from `bec9ba822e`. The final candidate passes
423 Debug tests, 427 ReleaseFast tests including four official C interop
cases, and both public authenticated FEC echo runs. DWARF compares six
hot types and all their member offsets.
[Layout comparison](layout-audit.json)

The 256-transfer comparison records 11,237 compact ACK records on its
relayed paths. Ratios below are candidate/baseline total UDP bytes with
paired bootstrap 95% intervals.

| Workload | Plain | FEC |
|---|---:|---:|
| Loopback echo64 | 0.921 [0.921, 0.923] | 0.919 [0.843, 0.991] |
| RTT20 echo64 | 0.927 [0.927, 0.927] | 0.939 [0.905, 0.940] |
| Rate10 bulk 512 KiB | 0.990 [0.989, 0.990] | 0.990 [0.989, 0.992] |

Rate10 server-side byte medians fell from 24,352 to 18,360 plain,
and from 25,432 to 19,433 with FEC. Both rate10 throughput intervals
cross parity. The first loopback FEC bulk throughput was
`0.798 [0.725, 0.927]`. The 64-transfer repeat puts that row at
`1.122 [0.923, 1.444]`. Loopback echo1024 FEC wire has a median
ratio of `1.035 [0.929, 1.089]`. All eight throughput intervals
cross parity in the separate 128-transfer native scaling matrix.
[Native comparison receipts](native-results.tar.gz)

## Compatibility and references

The mixed suite completed 128 authenticated transfers with each version
in both client and server roles, FEC off/on, RTT20 and RTT20 with loss.
It pairs the candidate with the immediate predecessor and with a
pre-compact-header executable. The relay saw zero compact ACK records
in these mixed transfers. [Mixed-version receipts](mixed-results.tar.gz)

The 312-transfer default QUIC comparison has nine bulk wins, one
crossing interval at plain loss1, and two rate10 losses. Rate10
throughput is `0.816 [0.790, 0.828]` plain and
`0.747 [0.721, 0.758]` FEC. The 384-transfer stock kcp-go scaling
comparison has 32 throughput intervals above parity. Native p50,
p99, CPU and peak RSS medians are lower in all 32 rows. Native wire
medians are lower in 16 rows.
[Reference receipts](reference-results.tar.gz)

## Reproduce

Run from the repository root and use the fixed images recorded by the
manifests. The archives preserve each result next to the original
peer logs. The checkers also accept paths in a separate extraction
directory.

```sh
ack_out=zig-out/kcp-compact-ack
evidence=docs/evidence/kcp_leadership/2026-12-20/compact-ack
baseline=zig-out/kcp-window-recovery/release/bin/netz-kcp-native-peer
candidate="$ack_out/release/bin/netz-kcp-native-peer"
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-native-peer build-kcp-scaling-peer -Doptimize=ReleaseFast -j4 --prefix "$ack_out/release" --summary all
taskset -c 2,4,5,6 python3 "$evidence/compare.py" "$baseline" "$candidate" --pairs 8 --output "$ack_out/paired-replay"
python3 "$evidence/check.py" "$ack_out/paired-replay/results.json"
```

## Publication

Commit `7d5f95cc5c` was pulled, reverified and pushed to
`kcp-notification-policy`. Rebuilt native and scaling peers match
the fixed qualification binaries. Post-pull checks cover 423 Debug
tests, 427 ReleaseFast tests, six hot layouts and 1,272 transfers
replayed from the committed archives.
[Publication receipt](publication.json)
