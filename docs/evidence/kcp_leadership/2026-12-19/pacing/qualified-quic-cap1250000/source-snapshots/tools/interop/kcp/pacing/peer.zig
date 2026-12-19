//! Explicit native pacing configuration and inherited-state fixture checks.
const std = @import("std");
const runtime = @import("netz").kcp.runtime;
pub const Config = runtime.Pacing;
pub fn read(environment: anytype) !Config {
    var config: Config = .{};
    if (environment.get("NETZ_KCP_PACING")) |value| config.enabled = try std.fmt.parseInt(u1, value, 10) != 0;
    if (environment.get("NETZ_KCP_PACING_RATE")) |value| config.max_bytes_per_second = try std.fmt.parseInt(u64, value, 10);
    return config;
}
pub fn verify(connection: *runtime.Connection, expected: Config) !void {
    var guard = connection.owner.lock();
    defer guard.unlock();
    const peer = try connection.owner.peerInstance(connection.id, connection.instance);
    if ((peer.pacer != null) != expected.enabled) return error.PacingPolicyMismatch;
    if (peer.pacer) |state| if (!std.meta.eql(state.config, expected)) return error.PacingPolicyMismatch;
}
pub fn report(config: Config, count: usize) void {
    std.debug.print("{{\"pacing\":{{\"enabled\":{s},\"max_bytes_per_second\":{d},\"burst_packets\":{d},\"queue_packets\":{d},\"max_queue_delay_ms\":{d},\"verified_connections\":{d}}}}}\n", .{ if (config.enabled) "true" else "false", config.max_bytes_per_second, config.burst_packets, config.queue_packets, config.max_queue_delay_ms, count });
}
