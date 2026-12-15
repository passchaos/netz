# Client admission and resource bounds

Client handshakes now retain the earlier of the caller deadline and the endpoint
handshake_timeout_ms budget. This matches the configured server pending lifetime
and prevents a long caller timeout from retaining a client admission slot.

A real UDP blackhole test fills the single pending slot, rejects a second
handshake, cancels the first, and verifies that the slot can be used again.
A five-second caller budget with a 200 ms configured handshake timeout expires
under the configured cap and retains no peer/pending client state. Every
endpoint initialization allocator failure point also releases ownership.
Debug passes 76 tests including four official ikcp interop tests and the FEC
example. Fixed performance binaries remain at 562da769c; ongoing baseline
measurements use their explicit source manifest.
