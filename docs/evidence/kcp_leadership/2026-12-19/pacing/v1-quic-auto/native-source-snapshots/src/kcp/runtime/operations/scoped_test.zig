//! Real connection waits subscribe to one instance and detach on cancellation.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const Impl = @import("../owner.zig").Impl;
const psk = [_]u8{0x42} ** 32;
const Probe = struct {
    var owner: *Impl = undefined;
    var target: *support.runtime.Connection = undefined;
    var other: *support.runtime.Connection = undefined;
    var watched: ?*const u32 = null;
    var wakes: usize = 0;
    var calls: usize = 0;
    var cancel: bool = false;
    var original_wake: *const fn (?*anyopaque, *const u32, u32) void = undefined;
    fn wake(userdata: ?*anyopaque, ptr: *const u32, maximum: u32) void {
        if (ptr == watched) wakes += 1;
        original_wake(userdata, ptr, maximum);
    }
    fn wait(_: ?*anyopaque, ptr: *const u32, expected: u32, until: std.Io.Timeout) std.Io.Cancelable!void {
        calls += 1;
        if (ptr == &owner.progress.raw or expected != 0) return error.Canceled;
        watched = ptr;
        var bytes: [5]u8 = undefined;
        const deadline = until.deadline;
        const count = other.readWithDeadline(&bytes, deadline) catch return error.Canceled;
        if (count != 5 or !std.mem.eql(u8, &bytes, "other") or wakes != 0) return error.Canceled;
        if (cancel) return error.Canceled;
        target.abort();
        if (wakes != 1) return error.Canceled;
    }
};
fn exercise(cancel: bool) !void {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.notification_policy = .per_connection;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const first = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    const second = try endpoint.impl.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    @memcpy(second.pending[0..5], "other");
    second.end = 5;
    var target: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = first.instance };
    var other: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 43, .instance = second.instance };
    try std.testing.expect(endpoint.impl.receive_mutex.tryLock());
    defer endpoint.impl.receive_mutex.unlock(io);
    var table = io.vtable.*;
    Probe.owner = endpoint.impl;
    Probe.target = &target;
    Probe.other = &other;
    Probe.watched = null;
    Probe.wakes = 0;
    Probe.calls = 0;
    Probe.cancel = cancel;
    Probe.original_wake = table.futexWake;
    table.futexWait = Probe.wait;
    table.futexWake = Probe.wake;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer endpoint.impl.io = io;
    var bytes: [5]u8 = @splat(0xaa);
    const result = target.readWithDeadline(&bytes, @import("../types.zig").deadline(io, .fromSeconds(1)));
    try std.testing.expectError(if (cancel) error.Canceled else error.ConnectionClosed, result);
    try std.testing.expectEqual(@as(usize, 1), Probe.calls);
    try std.testing.expect(Probe.watched != null);
    try std.testing.expectEqual(@as([5]u8, @splat(0xaa)), bytes);
    // A canceled stack subscription must be gone before the API returns.
    if (cancel) {
        target.abort();
        try std.testing.expectEqual(@as(usize, 0), Probe.wakes);
    }
    Probe.watched = null;
}
test "unrelated connection reads do not wake an instance subscription" {
    try exercise(false);
}
test "canceled connection subscriptions detach before subsequent abort" {
    try exercise(true);
}
