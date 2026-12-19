//! Native UDP handshake primitives. The runtime owns CSPRNG generation,
//! admission limits, retransmission, and acceptance replay/idempotency state.
pub const Client = @import("protocol.zig").Client;
pub const Server = @import("protocol.zig").Server;
pub const wire = @import("wire.zig");
test {
    _ = @import("protocol_test.zig");
}
