# Focused prompt candidate check

Eight fixed alternating pairs at N1/1024/FEC, CPUs 7/8, shared endpoints.
All 16 transfers pass completion/checksum/resource validation. Median rates are
32.456 versus 32.334 MiB/s, paired 0.990, CI [0.837, 1.016]. The interval
crosses parity. All unfavorable outliers are retained; this focused run alone
does not establish improvement or no regression. The independent full matrix
is under udp-batch-prompt-pairs and retains all 256 transfers.

An initial launch failed before any workload because the new binary/manifest
freeze selected a missing source path. Both failure records remain under
udp-batch/; the corrected freeze byte-verified the copied binary and used the
actual owning tools/interop/kcp/native/peer.zig source.
