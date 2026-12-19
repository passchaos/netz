const std = @import("std");
const support = @import("../rates/test_support.zig");

const Probe = struct {
    var calls: usize = 0;
    var original: *const fn (?*anyopaque, std.Io.Clock) std.Io.Timestamp = undefined;
    fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        calls += 1;
        return original(userdata, clock);
    }
};

test "ready connection input uses one continuously held deadline admission" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    @memcpy(p.pending[0..5], "ready");
    p.end = 5;
    const deadline = @import("../types.zig").deadline(io, .fromSeconds(1));
    var table = io.vtable.*;
    Probe.original = table.now;
    Probe.calls = 0;
    table.now = Probe.now;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer endpoint.impl.io = io;
    var out: [5]u8 = undefined;
    try std.testing.expectEqual(out.len, try connection.readWithDeadline(&out, deadline));
    try std.testing.expectEqualStrings("ready", &out);
    try std.testing.expectEqual(@as(usize, 1), Probe.calls);
    try std.testing.expect(!p.read_busy);
}

test "expired ready input keeps its bytes and direction available" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    @memcpy(p.pending[0..5], "ready");
    p.end = 5;
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    var out: [5]u8 = undefined;
    try std.testing.expectError(error.Timeout, connection.readWithDeadline(&out, expired));
    try std.testing.expectEqual(@as(usize, 0), p.start);
    try std.testing.expect(!p.read_busy);
    try std.testing.expectEqual(out.len, try connection.readWithTimeout(&out, .fromSeconds(1)));
    try std.testing.expectEqualStrings("ready", &out);
}
