//! Per-connection FEC timing and parity protection policy.
const std = @import("std");
const Connection = @import("../connection.zig").Connection;
const types = @import("../types.zig");
pub const Policy = struct {
    /// Seal a partial outgoing group after this many milliseconds.
    max_group_age_ms: u32 = 5,
    /// Retain incomplete incoming groups for recovery for this many milliseconds.
    max_retained_age_ms: u32 = 100,
    /// Emit parity for a sealed group only when it holds at least this many data shards.
    min_parity_data_shards: u8 = 1,
    /// Skip parity when the last two data shards of a group were at least this
    /// many milliseconds apart. Zero disables the gap check.
    skip_parity_gap_ms: u32 = 0,
    pub fn validate(self: Policy) !void {
        if (self.max_group_age_ms == 0 or self.max_group_age_ms > 60000 or
            self.max_retained_age_ms == 0 or self.max_retained_age_ms > 60000 or
            self.min_parity_data_shards == 0 or self.skip_parity_gap_ms > 60000)
            return error.InvalidFecPolicy;
    }
};
pub fn set(connection: *Connection, policy: Policy) !void {
    try policy.validate();
    const owner = connection.owner;
    var guard = owner.lock();
    defer guard.unlock();
    if (owner.closed) return error.EndpointClosed;
    const p = try owner.peerInstance(connection.id, connection.instance);
    const encoder = if (p.encoder) |*e| e else return error.FecDisabled;
    const decoder = if (p.decoder) |*d| d else return error.FecDisabled;
    if (policy.min_parity_data_shards > encoder.config.data_shards) return error.InvalidFecPolicy;
    try encoder.setParityPolicy(.{ .min_parity_data_shards = policy.min_parity_data_shards, .skip_parity_gap_ms = policy.skip_parity_gap_ms });
    encoder.config.max_group_age_ms = policy.max_group_age_ms;
    decoder.config.max_age_ms = policy.max_retained_age_ms;
    // Pending group deadlines use the new configuration immediately. Sample the
    // clock under state so earlier deadlines reach the shared timer queue.
    const now = @as(u64, @intCast(types.nowNs(owner.io))) / std.time.ns_per_ms;
    p.reschedule(now);
    owner.changed();
}
pub fn get(connection: *Connection) !Policy {
    const owner = connection.owner;
    var guard = owner.lock();
    defer guard.unlock();
    if (owner.closed) return error.EndpointClosed;
    const p = try owner.peerInstance(connection.id, connection.instance);
    const encoder = if (p.encoder) |*e| e else return error.FecDisabled;
    const decoder = if (p.decoder) |*d| d else return error.FecDisabled;
    const parity = encoder.parityPolicy();
    return .{
        .max_group_age_ms = encoder.config.max_group_age_ms,
        .max_retained_age_ms = decoder.config.max_age_ms,
        .min_parity_data_shards = parity.min_parity_data_shards,
        .skip_parity_gap_ms = parity.skip_parity_gap_ms,
    };
}
