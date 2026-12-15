# Shared endpoint concurrency checkpoint

The full KCP industry-leading goal remains active. This checkpoint implements
concurrent endpoint ownership; it is not a production performance ranking.

A real UDP regression first reproduced Timeout with a blocked reader and two
concurrent message writers: writer 1 stopped at sequence 0 while its peer was
active. Eight simultaneous FEC connections also timed out. The original v5 log
is retained. Waiters parked behind the receive lock could not recheck delivered
state while another reader continued receiving. State generation/futex wakeups
now notify all waiters; the receive owner separately races UDP, timers and
producer activity, then joins every arm before reusing its buffer.

Validation covers eight connections sharing each endpoint on one and four
executors, bounded two-segment write queues, two atomic message writers sharing
one connection with a blocked reader, abort wakeup, canceled accept followed by
reuse, shutdown during pending connect/accept, and an application-owned pump
servicing ACKs while callers are idle. ReleaseFast passes 72 tests including
four official ikcp interop tests; the authenticated FEC example and native peer
build pass. Windows GNU compilation passes. The macOS compilation attempt fails
because this Linux host has no Security/CoreFoundation framework SDK; its raw
log is retained and the macOS gate remains open.

Deinit still requires all operations joined; concurrent destruction is not
supported. Batched I/O, wildcard reply-source preservation, rate control/OOB,
expanded resource/security/lifecycle tests and kcp-go qualification remain open.
