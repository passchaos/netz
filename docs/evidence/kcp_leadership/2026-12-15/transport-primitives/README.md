# Native UDP transport building blocks

FEC packet encoding/decoding supports prompt systematic data, bounded retained
bytes/group count, expiry, adaptive profiles and deadline-sealed partial groups.
Erasure/reordering/duplicate/output-failure/allocation-failure tests pass. The
composed encrypted-FEC/ARQ test delivers original messages once in order after
erased ciphertext datagrams. The packet envelope is native; the RS matrix
matches kcp-go, without claiming its FEC envelope is identical.

PSK-HMAC authenticates an ephemeral X25519 handshake. Stateless cookies bind
return IP/port and issuance buckets. Fresh acceptance entropy prevents finish
replay from reusing traffic keys. Complete packets and masters match an
independent Go X25519/HMAC/HKDF vector.

The integrated suite passes 62 tests (58 native/aggregation plus four official
KCP interop cases). Debug, ReleaseFast and Windows GNU compilation pass.
The runtime still must supply fresh CSPRNG seeds/nonces, erase ephemeral
secrets, preserve active acceptance idempotency, bound admission and own UDP
connection lifecycle, deadlines/cancellation and scheduling. These primitives
alone do not establish industry leadership.
