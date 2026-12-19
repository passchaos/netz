//! Native Zig implementation of the official KCP reliable ARQ wire protocol.
//! A session has no sockets, handshake, authentication, encryption, FEC or
//! multiplexing. The application establishes a matching conversation ID,
//! supplies monotonic time, and carries output datagrams over its UDP runtime.
pub const runtime = @import("runtime/mod.zig");
pub const handshake = @import("handshake/mod.zig");
pub const crypto = @import("crypto/mod.zig");
pub const fec = @import("fec/mod.zig");
pub const wire = @import("wire.zig");
pub const Session = @import("session.zig").Session;
pub const Config = @import("session.zig").Config;
pub const CongestionStartup = @import("congestion/startup.zig").Startup;
pub const Output = @import("session.zig").Output;
pub const Stats = @import("session.zig").Stats;
test {
    _ = wire;
    _ = fec;
    _ = crypto;
    _ = handshake;
    _ = runtime;
    _ = @import("session_test.zig");
    _ = @import("receive_test.zig");
    _ = @import("ack_test.zig");
    _ = @import("configure_test.zig");
    _ = @import("congestion/startup_test.zig");
    _ = @import("congestion/adaptive_test.zig");
    _ = @import("pacing_test.zig");
}
