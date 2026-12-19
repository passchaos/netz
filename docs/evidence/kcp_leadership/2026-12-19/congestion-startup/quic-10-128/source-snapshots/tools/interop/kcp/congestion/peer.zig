//! Explicit congestion startup and inherited-state verification for fixtures.
const std = @import("std");
const runtime = @import("netz").kcp.runtime;
pub const Startup = runtime.CongestionStartup;

pub fn read(environment: anytype) !Startup {
    var startup: Startup = .{};
    if (environment.get("NETZ_KCP_INITIAL_CWND")) |value| startup.initial_window = try std.fmt.parseInt(u16, value, 10);
    if (environment.get("NETZ_KCP_INITIAL_SSTHRESH")) |value| startup.slow_start_threshold = try std.fmt.parseInt(u16, value, 10);
    try startup.validate(256);
    return startup;
}
pub fn verify(connection: *runtime.Connection, expected: Startup) !void {
    var guard = connection.owner.lock();
    defer guard.unlock();
    const peer = try connection.owner.peerInstance(connection.id, connection.instance);
    if (peer.session.cwnd != expected.initial_window or peer.session.ssthresh != expected.slow_start_threshold)
        return error.CongestionStartupMismatch;
}
pub fn report(startup: Startup, count: usize) void {
    std.debug.print("{{\"congestion_startup\":{{\"initial_window\":{d},\"slow_start_threshold\":{d},\"verified_connections\":{d}}}}}\n", .{ startup.initial_window, startup.slow_start_threshold, count });
}
