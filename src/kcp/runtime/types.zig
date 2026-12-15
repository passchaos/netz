//! Native UDP connection options and observable lifecycle state.
const std = @import("std");
const hs = @import("../handshake/mod.zig");
pub const Options = struct {
    psk: [32]u8,
    key_id: u32 = 0,
    parameters: hs.wire.Parameters = .{},
    max_connections: usize = 128,
    max_pending: usize = 16,
    max_draining: usize = 32,
    handshake_timeout_ms: u32 = 5000,
    idle_timeout_ms: u32 = 30000,
    drain_timeout_ms: u32 = 1000,
    send_window: u16 = 256,
    max_send_segments: usize = 512,
    congestion_control: bool = true,
    network_interface: ?@import("../../runtime.zig").NetworkInterface = null,
    pub fn validate(self: Options) !void {
        try self.parameters.validate();
        if (self.max_connections == 0 or self.max_connections > 65535 or self.max_pending == 0 or self.max_pending > self.max_connections or self.max_draining > 65535 or self.handshake_timeout_ms == 0 or self.drain_timeout_ms == 0 or self.send_window == 0 or self.max_send_segments == 0) return error.InvalidOptions;
    }
};
pub const Status = enum { pending, active, closing, draining };
pub const CloseReason = enum(u8) { graceful = 0, aborted = 1, idle = 2, protocol = 3 };
pub const Event = union(enum) { accepted: u64, readable: u64, closed: struct { id: u64, reason: CloseReason } };
pub const Stats = struct { accepted: u64 = 0, rejected: u64 = 0, invalid_packets: u64 = 0, authentication_failures: u64 = 0, received_datagrams: u64 = 0, sent_datagrams: u64 = 0, received_bytes: u64 = 0, sent_bytes: u64 = 0 };
pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
pub fn deadline(io: std.Io, duration: std.Io.Duration) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = duration });
}
