# Live configuration and resource boundary checks

Validated MTU/window/timing/minimum-RTO/ACK-policy/stream-mode setters preserve
queued and in-flight data, and reject incompatible changes before mutation.
Cumulative ACKs beyond send_next are rejected during complete input validation.
Zero-millisecond RTT is a legitimate sample and updates the adaptive timeout.
ACK policy changes retain the original first-arrival deadline.

The large-window test first reproduced OutOfMemory when recv tried to reserve
65535 queue slots for a four-byte message inside a 16 KiB allocator. The fixed
path reserves only buffered segments that could be promoted after delivery.
It keeps allocation failure before copying/consuming application bytes.
The original failing test output is retained in large-window-before.log.

The final suite passes 37 tests (33 native/aggregation plus four official ARQ
interop cases) in Debug and ReleaseFast. Windows GNU compilation also passes.
These are core improvements; production UDP/FEC/AEAD gates remain open.
