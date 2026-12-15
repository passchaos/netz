# Peer instance identity and admission reservations

Real native UDP cookie/X25519/AEAD handshakes reuse wire ID 42 after abort/drain.
Three regressions first fail: the old handle returns the new peer's remote
address, an old abort removes the new peer, and an authenticated incoming HELLO
receives a cookie for an outgoing reserved ID. The original failures are retained.

Connection values now include a monotonic endpoint-local instance. Every
operation and getter checks ID+instance; abort/direction release/provisional
cleanup cannot affect another instance. Incoming authenticated HELLO/FINISH reject
outgoing reserved IDs. A fourth regression cancels an unexposed connect after
another internal operation occupies its ID, proving cleanup preserves that peer.

Debug passes 115 tests and Windows GNU compiles. ReleaseFast/example/build/runtime
verification and commit/pull/retest/push remain in progress. Wire formats and
the complete industry-leading objective are unchanged; FEC and other open gates
remain documented separately.

The layout-preserving version passes 115 Debug tests and Windows GNU compilation.
It stores the wire ID once in the timer node, retains instance identity in Peer,
and keeps session/crypto offsets stable. The instance allocator follows hot
Owner fields. Initial 4 MiB pair data retains a measurable 0.4% FEC/congestion
cost; the revised fixed binary and pair verification remain in progress.

The final layout version passes Debug/ReleaseFast 115 tests, Windows GNU compile
and authenticated echo/native/scaling builds. Its 64 fixed 4 MiB pairs verify
bytes and all four profiles: no-FEC intervals exceed parity, FEC intervals cross
parity. No significant regression is established. Earlier failures/costs remain.
