# First native UDP batch targeted pairs

Sixteen byte-verified transfers, eight alternating fixed native pairs, N256,
1024 bytes, FEC 10+3/default 5 ms, shared endpoints, CPUs 7/8. Baseline is
netz-kcp-generation-layout-scaling; initial candidate is netz-kcp-udp-batch-scaling.
Both source patches/hashes and all raw attempts are retained.

Median throughput 17.072 to 19.275 MiB/s;
paired ratio 1.125, 8/8 wins, interval
1.055-1.141. CPU 2.920 to
2.562 s. This is implementation progress, not leadership.

A later real-UDP regression shows a waiting batch receiver returned one packet
when 32 were already available. The drain-after-wait fix and batch counters
are being requalified separately, without overwriting this initial candidate.
Full original matrix and remaining goal gates stay required.
