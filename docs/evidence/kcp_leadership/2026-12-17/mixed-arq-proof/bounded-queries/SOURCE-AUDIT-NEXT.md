# Current source checks and the next bounded audit

The current receive pump refreshes `operation_now_ms` after socket I/O and
state reacquisition (`src/kcp/runtime/pump.zig`). Core input shrinks `send_una`
after cumulative UNA and explicit ACK removal (`src/kcp/receive.zig` and
`state.zig`). These current sources do not support a stale receive-clock or
delayed cumulative-prefix repair; do not infer either from the RTT profile.

One concrete parser/RTT case still needs direct evidence: the ACK branch in
`receive.zig` samples RTT before checking whether that sequence is present in
the send buffer. The complete-packet validation bounds UNA but does not bound
the ACK sequence for sampling. A future or already-retired ACK can therefore
reach the sampling call. Add a direct regression after this fixed-source
qualification, then preserve legitimate cumulative ACKs, retransmission
timestamps, wrap, malformed-suffix atomicity and official interop when fixing it.
This is a source finding, not yet a separately demonstrated runtime failure.

The largest measured remaining latency gap is isolated N256/FEC: 1024-byte p99
is 50.28950 versus Go 13.46580 ms, despite favorable throughput and CPU. For
64 bytes, isolated p99 is 41.80603 versus shared 6.99539 ms; isolated median
latency and throughput are better than shared. Profile receive/task scheduling
and inspect the socket's existing yield behavior before choosing a fairness
repair. Capacity alone does not explain that distribution.

Warm FEC wire remains higher than Go. The encoder deliberately sends one
ACK-proven parity to announce real group size and release receiver storage;
earlier removal without an announcement increased retained memory and was
rejected. Any lighter retirement control needs actual group-proof evidence,
legacy compatibility, replay/key-budget checks and bounded loss/expiry behavior.

Core congestion growth and fast-ACK accounting currently run once per input
datagram. Do not assume ACK record packing is free: preserve or explicitly
qualify those effects before changing transport ACK batching. The full original
current-platform objective and ACCEPTANCE.md requirements remain active.
