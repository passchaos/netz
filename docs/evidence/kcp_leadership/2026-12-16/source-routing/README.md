# Wildcard UDP source routing

Linux own-provider endpoints capture actual destination/interface and retain
per-peer source addresses for handshake, ARQ, FEC and timer output. Cookies
bind local address/port and reject replay across a wildcard listener's local
addresses. Interface changes apply after authenticated identity validation.
Timer work clears the current packet source before servicing client retries.

Debug and ReleaseFast: 103/103 tests passed. ReleaseFast also builds the native
benchmark and verifies the authenticated echo example. Windows GNU ReleaseFast
compilation passes. Real IPv4 two-address and IPv6 transport tests cover echo,
close and FEC timers. Unit tests validate CMSG lengths and IPv6 scope.

Native source capture remains Linux own-provider only; other I/O providers use
ordinary UDP selection. macOS SDK/runtime qualification, batching, rate control
and full performance leadership remain open.
