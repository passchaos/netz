# Fixed-baseline CPU profile

The preserved `netz-kcp-ikcp-baseline` binary from the first direct comparison
transferred 1 GiB over loopback with batched ACKs. Client/server ran on CPUs 9/10.
`perf record -e cycles:u -F 199 --call-graph fp` captured 449 user-space samples
with no lost samples. Both original process logs retain the verified byte count
and checksum. The client completed the transfer in 3.155 seconds.

The profile is baseline evidence, not an optimized result. About 26.8% of user
samples fall in the transport service path, 26.7% in the application benchmark
body (including checksum work), 8.9% in clock_gettime, 5.7% in native session
flush, 4.4% in memcpy and 4.1% in malloc. Inlined code and the small sample count
limit fine attribution. Preserve application validation equally in both arms;
do not credit its cost to the protocol or silently change the workload during
an optimization comparison.

The next performance work should quantify clock/scheduling, payload allocation,
and queue/copy costs separately, using fixed before/after binaries and paired
runs. No queue or allocation optimization is claimed from this profile alone.
