//! Per-connection FEC timing and parity protection policy.
const std = @import("std");
const Connection = @import("../connection.zig").Connection;
const types = @import("../types.zig");
pub const Policy = @import("parameters.zig").Policy;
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
    owner.changedPeer(p);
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
