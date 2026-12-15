# Fixed-binary production CPU profile

Both roles verify a 128 MiB encrypted AES-256-GCM, FEC 10+3 and congestion-enabled
loopback transfer before exiting. Native binary/source is fixed at 562da769c,
matching the complete eight-round baseline. The measured profile throughput is
55.7 MiB/s, for diagnosis rather than qualification with sampling overhead.

The user-cycle profile has 452 client and 400 server samples with zero reported
lost samples. Client self samples show clock_gettime about 22%, FEC encoder
finish about 19%, memset about 7.5%, AES CTR about 7.2%. Receiver clock_gettime
is about 37%, AES CTR about 7.2%, memset about 5.8%; task allocation/scheduling
and FEC matrix setup are additional costs. Call trees identify repeated strict
deadline/mutex checks and protocol timestamp reads. Application checksum work
is separate and is not attributed to the protocol.

Prioritize duplicate clock/deadline work and stream copying, then scalar FEC.
Retain strict absolute deadline checks; a runtime cached clock does not advance
without yielding and cannot replace those checks. SIMD work must match independent
polynomial/RS vectors, unaligned tails and allocation/error gates, and then pass
paired production measurements before claiming a win.

Compressed raw perf recordings are retained without dropping samples. Decompress
one to a temporary .data file and use perf report --stdio --no-children -g none
for the flat table, or the full reports here for call stacks. Live source may
have advanced; native-build.json gives the exact fixed source/binary identity.
