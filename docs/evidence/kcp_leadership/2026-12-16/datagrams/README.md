# Authenticated unreliable datagrams

The optional capability is negotiated in signed handshake parameters; a server
cannot enable it beyond the client advertisement. Disabled defaults preserve
legacy byte vectors. Both peers must enable datagrams; maxDatagramSize is zero
otherwise. Messages bypass ARQ/FEC but retain AEAD, directional keys, replay
filtering and key updates. Receiving owns payloads outside the shared decrypt
buffer, bounded by count and byte limits; overflow increments dropped_oob.

Real UDP tests cover simultaneous blocked stream reads and datagram echo with
FEC on/off, MTU rejection, empty messages, short-output message retention,
capability downgrade, tampering, replay and overflow. Independent polynomial/RS,
AEAD and handshake vectors remain valid. Queue and combined encrypted/FEC peer
initialization pass every allocator failure point; failed peer initialization
also erases the copied crypto context. Debug and ReleaseFast pass 83 tests
including four official ikcp interop tests and the FEC example; Windows GNU
compilation passes.

This completes the native datagram feature, not industry-leading qualification.
The fixed performance baseline still uses the earlier 562da769c binary with this
capability disabled. Rate control, batching, wildcard reply-source preservation,
expanded resource/lifecycle/platform and performance qualification remain open.
