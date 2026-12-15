# Native authenticated UDP owner

The native UDP endpoint now connects, accepts, routes authenticated data and
handles close/EOF with per-peer ARQ/FEC/crypto state. Cookies precede allocation;
server handles appear only after encrypted confirmation. CSPRNG handshake
material and ephemeral/master copies are erased. Connection/admission/draining
counts are bounded. Inactive ARQ updates are suspended. Socket send deadline
races cancel/join borrowed-buffer tasks before reuse.

Tests exercise real encrypted UDP echo/close with and without FEC, a 32 KiB
stream through a one-segment send queue, wrong-PSK timeout/no admission, and
retention of queued local data during remote close. The public write API reports
an exact committed prefix, and stream reads support arbitrary output sizes.

A 12-case two-process smoke verifies echo and completed bulk transfer through
loopback, 20 ms RTT and seeded 1% loss, with and without FEC. The original lossy
FEC close timed out when one peer exited before confirmation could retry.
Both fixture peers now service draining state and the protocol waits for local
queued data before acknowledging remote close. The failing log is preserved in
close-timeout-before.log; smoke-results.json and both peer logs retain the clean
recheck. These Debug smoke timings are correctness evidence, not performance.

The integrated suite passes 67 tests (63 native/aggregation and four official
ARQ interop cases), in Debug and ReleaseFast. Windows GNU compilation and the
public run-kcp-echo recipe pass. The native peer reuses the original numbered
payload/byte verification/receipt timing workload through a transport factory.

Operations on one endpoint are currently serialized by their caller. Concurrent
owner pumps, batched I/O, wildcard source preservation, OOB/rate controls,
expanded lifecycle/portability checks and kcp-go comparisons remain required.
The full industry-leading objective is not achieved by this checkpoint.
