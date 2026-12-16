# Per-connection FEC protection policy

The source baseline is pushed 4db3727fd351461134b4ad5903af1fc98f967d4c.
Its fixed operation-alias production/scaling binaries match the baseline's
complete runtime hashes, new-source text and workload text. Their original
manifests and hashes are preserved without relabeling the earlier qualification.

`Connection.setFecPolicy` and `fecPolicy` expose outgoing partial-group age,
the minimum real-data count for parity, a gap threshold between the final two
data shards, and local incoming group retention. Defaults remain 5/100 ms,
minimum one data shard and no gap check. The setter validates the negotiated
profile and instance under endpoint state, updates existing group deadlines in
the indexed queue and wakes progress. It allocates no additional policy store.
The encoder tracks wrapping data timestamps. The first candidate grows its
config/state by 16 bytes; DWARF confirms Encoder 176 to 192 and Peer 4960 to
4976. The refinement stores policy/history after the maximum output frame in
the existing frame allocation, retaining the original eight-byte owned config
and encoder fields. Policy logic lives in cohesive fec/policy and
runtime/protection modules with tests beside the logic.

Skipped groups immediately send systematic data, advance group identity and
rely on ARQ for unrecovered loss. Once coding has started, its pending parity
keeps the original group/index across policy changes and output failure.
Singletons have no inter-shard gap. Longer ages or higher minimum counts can
reduce redundancy while delaying/reducing loss repair. Incoming memory/group
caps and negotiated shard counts remain enforced. This is an application
control API; no automatic adaptation algorithm or new default is promoted.

The first candidate's Debug suite has 172 passing tests; ReleaseFast plus
official C interop has 176. Its authenticated FEC echo passes. The refinement
has 174 passing Debug and 178 ReleaseFast/official C interop tests, adding
maximum-frame metadata isolation and parity changes using history from before
activation. The current public authenticated FEC echo passes in Debug. New tests cover policy bounds and
atomic rejection, disabled FEC, stale/closed/reused instances, independent
connections, pending encoder/decoder deadlines moving earlier and later,
threshold/gap boundaries, clock/group wrap, failure retries, unchanged full-group
recovery and encrypted ARQ fallback after skipped partial parity. A real UDP
packet test observes prompt data with no partial parity, followed by all five
encrypted packets in a complete 3+2 group with a new group ID.

The first ARQ fallback test used 200 ms, before standard mode's initial 225 ms
retransmit deadline, and failed with expected two packets/found one. Correcting
the simulated retransmit time to 1000 ms makes the test verify actual retry and
late-original duplicate suppression. Both failed and passing logs are retained.
Initial release build logs precede compact timestamp state and expanded tests;
the final manifests identify the final builds used for timing.

The pinned kcp-go source is f7d332cad5a5abc5ded9bc02f89f81803ffff866.
Its stock session passes a fixed 500 ms gap to an encoder that generates parity
only on complete groups. Its final-two-packet gap rule motivated the configurable
native rule, while native partial-group protection remains enabled by default.
Exact fetched source hashes/URLs are in pinned-reference-policy.json.

Final fixed binaries are netz-kcp-policy-production/scaling. Three matrices use
disjoint CPUs: native bulk 4/5/6, native scaling 7/8 and stock-Go scaling 12/13.
They preserve every round, checksum/receiver receipt, CPU/RSS and source identity.
Unrelated host compilation and simultaneous disjoint-CPU matrices limit absolute
capacity conclusions. The first candidate completes all 320 native transfers
without failures; both independent checkers pass. Its FEC/no-congestion bulk
regresses, paired 0.9817, interval 0.7292-0.9971, 1/8 wins. Native N1/1024/FEC
also regresses, 0.9676, interval 0.9514-0.9962. It is not adopted. Its full
stock-Go matrix verifies all 384 transfers with no failures and 29/32 throughput
intervals above parity. N256/1024/FEC remains slower: shared 17.303 versus Go
25.431 MiB/s, ratio 0.6802; isolated 21.548, ratio 0.8439, p99 69.781 versus
Go 15.142 ms. These observations are from the rejected candidate.

The refined fixed binaries are netz-kcp-policy-frame-production/scaling.
`verify_layout.py` confirms all 73 direct member offsets and the full sizes of
Owner (848), Peer (4960) and Encoder (176) match baseline. The existing frame
allocation grows by only 16 bytes per encoder, with no added allocation count.
All 64 bulk and 256 native scaling transfers complete, both independent
checkers pass, and every one of their 20 throughput intervals crosses parity.
There is no demonstrated gain or significant regression; this does not prove a
strict no-regression bound. FEC/no-congestion bulk is 0.9902, interval
0.9843-1.0002, 2/8 wins; N1/1024/FEC is 1.0047, interval 0.9978-1.0562,
5/8 wins. N256/1024/FEC is 0.9918, interval 0.9814-1.0045, 2/8 wins.
The refined stock-Go qualification verifies all 384 transfers with no failures;
the independent checker passes and 29/32 throughput intervals exceed parity.
N256/1024/FEC shared remains 21.261 versus Go 28.294 MiB/s, paired 0.7472,
interval 0.7454-0.7649, 0/8 wins. CPU is 2.315 versus 1.569 seconds and peak
process RSS sums are 32262 versus 87110 KiB. Isolated is 27.923 versus 28.294,
paired 0.9695, interval 0.9306-1.0031, with p99 52.459 versus 14.150 ms.
The full 704 refined transfers establish this functional checkpoint's evidence,
not industry leadership. The required commit/pull/reverification/push sequence
is the checkpoint completion boundary.

Original remaining acceptance includes shared-endpoint N256 FEC throughput,
isolated tail latency, pacing, adaptation, lifecycle/security/resource pressure
and current official ikcp/QUIC comparative gates. The current profile's clock and
broadcast-wake costs remain next work. The full Linux/aarch64 goal stays active.
