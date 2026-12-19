//! Peer removal and every allocation failure release the optional timer store.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const types = @import("../types.zig");

fn createAndRemove(allocator: std.mem.Allocator, io: std.Io, protected: bool) !void {
    var options = support.options(protected, true, false);
    options.max_connections = 2;
    options.max_pending = 2;
    options.max_draining = 2;
    options.idle_timeout_ms = 0;
    options.pacing.enabled = true;
    var endpoint = try support.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const owner = endpoint.impl;
    const peer = try owner.create(42, .{ .ip4 = .loopback(12345) }, options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    const now = types.nowNs(io);
    try peer.pacer.?.push(.data, "queued", null, 100, now);
    peer.reschedule(now / std.time.ns_per_ms);
    try std.testing.expectEqual(@as(usize, 1), owner.pacing_timers.?.len);
    owner.remove(42);
    try std.testing.expectEqual(@as(usize, 0), owner.pacing_timers.?.len);
    try std.testing.expectEqual(@as(usize, 0), owner.peers.count());
}

test "pacing indexed deadlines and endpoint storage release every allocation failure" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        try std.testing.checkAllAllocationFailures(support.allocator, createAndRemove, .{ backend.io(), protected });
    }
}
