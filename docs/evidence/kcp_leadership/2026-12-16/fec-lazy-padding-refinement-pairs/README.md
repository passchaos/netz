# Physical padding refinement against the initial lazy candidate

Eight alternating fixed pairs at N256, payload 64/1024, FEC 10+3, CPUs 7/8,
shared endpoints. All 32 transfers pass completion/checksum/resource qualification.
Every raw log and exact source/binary manifest remains in results.json.

64-byte paired ratio is 1.033, CI [0.975, 1.140], 6/8 wins; 1024-byte ratio is
1.013, CI [0.981, 1.067], 5/8 wins. Both intervals cross parity, so this direct
comparison proves neither an additional throughput gain nor a significant
regression. CPU medians are 1.586 to 1.547 s and 2.243 to 2.200 s, respectively.
The combined optimization's proven gains against the pushed UDP batch baseline
are documented in the complete 256-transfer native matrix. No refinement-only
industry claim is made. All original FEC/parity/deadline behavior remains.
