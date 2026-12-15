# Profiled optimization verification

Debug and ReleaseFast pass 92 tests including official ikcp interop and the UDP
FEC example; optimized native peer builds and Windows GNU compilation passes.
New tests cover every GF coefficient/tail/unaligned and exact-alias case,
borrowed generator lifetime/compaction, fixed profile rejection before allocation,
allocation-free single erasure recovery, empty/partial/direct stream reads with
expired deadlines, optional ACK FEC authentication, dropped terminal ACK repair
and closed-state preservation after output failure. The full 448-transfer
kcp-go matrix and 64 direct native pairs are retained in sibling directories.
