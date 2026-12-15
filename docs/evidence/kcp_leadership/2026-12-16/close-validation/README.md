# Authenticated close validation

An unknown close reason previously returned InvalidPacket after writing
remote_final. A subsequent read could expose a graceful EOF from rejected
metadata. The reason now validates before changing remote_final/reason; queued
local data remains intact. A valid authenticated abort now yields
ConnectionClosed rather than graceful EOF.

Two focused tests preserve the invalid-close state and distinguish authenticated
abort from graceful close. Debug passes 74 tests including four official ikcp
interop tests and the real UDP FEC example. The fixed production benchmark
binaries remain at the earlier 562da769c checkpoint for a stable baseline.
