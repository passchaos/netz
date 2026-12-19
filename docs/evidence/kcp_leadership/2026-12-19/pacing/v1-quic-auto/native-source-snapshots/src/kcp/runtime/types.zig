//! Native UDP connection options and observable lifecycle state.
const std = @import("std");
const hs = @import("../handshake/mod.zig");
pub const NotificationPolicy = enum { broadcast, per_connection };
pub const CongestionStartup = @import("../congestion/startup.zig").Startup;
pub const Pacing = @import("pacing/config.zig").Config;
pub const Options = struct {
    psk: [32]u8,
    key_id: u32 = 0,
    parameters: hs.wire.Parameters = .{},
    /// Per-connection initial window and slow-start threshold, in segments.
    congestion_startup: CongestionStartup = .{},
    pacing: Pacing = .{},
    max_connections: usize = 128,
    max_pending: usize = 16,
    max_draining: usize = 32,
    handshake_timeout_ms: u32 = 5000,
    idle_timeout_ms: u32 = 30000,
    drain_timeout_ms: u32 = 1000,
    send_window: u16 = 256,
    max_send_segments: usize = 512,
    congestion_control: bool = true,
    fec_protect_acks: bool = false,
    /// Initial policy for every negotiated FEC connection, before first data.
    fec_policy: @import("protection/parameters.zig").Policy = .{},
    udp_batch_size: u8 = 32,
    max_queued_datagrams: usize = 32,
    max_queued_datagram_bytes: usize = 65536,
    network_interface: ?@import("../../runtime.zig").NetworkInterface = null,
    /// Broadcast preserves the established scheduler. Per-connection mode
    /// reduces unrelated wakes; qualify its CPU/latency tradeoffs for the load.
    notification_policy: NotificationPolicy = .broadcast,
    /// Honor exact retry deadlines and allow RTT-aware gap retries, including
    /// one early retry without new data. Repeated gap retries wait for RTO.
    early_retransmit: bool = true,
    pub fn validate(self: Options) !void {
        if (self.udp_batch_size == 0 or self.udp_batch_size > @import("udp/types.zig").max_batch) return error.InvalidOptions;
        try self.parameters.validate();
        try self.fec_policy.validate();
        if (self.parameters.fec_data == 0) {
            if (!std.meta.eql(self.fec_policy, @as(@TypeOf(self.fec_policy), .{}))) return error.FecDisabled;
        } else if (self.fec_policy.min_parity_data_shards > self.parameters.fec_data) return error.InvalidFecPolicy;
        if (self.parameters.datagrams and (self.max_queued_datagrams == 0 or self.max_queued_datagrams > 65535 or self.max_queued_datagram_bytes == 0 or self.max_queued_datagram_bytes > 64 * 1024 * 1024)) return error.InvalidOptions;
        if (self.max_connections == 0 or self.max_connections > 65535 or self.max_pending == 0 or self.max_pending > self.max_connections or self.max_draining > 65535 or self.handshake_timeout_ms == 0 or self.drain_timeout_ms == 0 or self.send_window == 0 or self.max_send_segments == 0) return error.InvalidOptions;
        try self.congestion_startup.validate(self.send_window);
        try self.pacing.validate(self.parameters.fec_parity);
    }
};
pub const Status = enum { pending, active, closing, draining };
pub const CloseReason = enum(u8) { graceful = 0, aborted = 1, idle = 2, protocol = 3 };
pub const Event = union(enum) { accepted: u64, readable: u64, datagram: u64, closed: struct { id: u64, reason: CloseReason } };
pub const Stats = struct { timer_visits: u64 = 0, sent_oob: u64 = 0, received_oob: u64 = 0, dropped_oob: u64 = 0, accepted: u64 = 0, rejected: u64 = 0, invalid_packets: u64 = 0, authentication_failures: u64 = 0, received_datagrams: u64 = 0, sent_datagrams: u64 = 0, received_bytes: u64 = 0, sent_bytes: u64 = 0, sent_batches: u64 = 0, received_batches: u64 = 0, max_received_batch: usize = 0, dropped_staged_datagrams: u64 = 0 };
pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
pub fn deadline(io: std.Io, duration: std.Io.Duration) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = duration });
}
