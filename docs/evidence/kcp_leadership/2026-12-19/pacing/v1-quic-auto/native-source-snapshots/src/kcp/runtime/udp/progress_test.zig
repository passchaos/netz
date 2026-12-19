//! State waiters cannot observe intermediate dispatch while state is held.
const std = @import("std");
const runtime = @import("../mod.zig");
const Backend = @import("../../../runtime.zig").Backend;
const crypto = @import("../../crypto/mod.zig");
const wire = @import("../../wire.zig");
const Outgoing = @import("types.zig").Outgoing;
const subscriptions = @import("../waiters/registry.zig");
const signals = @import("../waiters/signals.zig");
const a = std.testing.allocator;
const psk = [_]u8{0x42} ** 32;
const messages = [_][]const u8{ "one", "two", "three" };
const Probe = struct {
    var word: *const u32 = undefined;
    var wakes: usize = 0;
    var original: *const fn (?*anyopaque, *const u32, u32) void = undefined;
    fn wake(userdata: ?*anyopaque, ptr: *const u32, maximum: u32) void {
        if (ptr == word) wakes += 1;
        original(userdata, ptr, maximum);
    }
};
fn exercise(datagrams: bool, invalid: bool, allocation_failure: bool) !void {
    var backend = try Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(a, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = .{ .stream = false, .datagrams = datagrams, .ack_threshold = 16, .ack_delay_ms = 1 }, .udp_batch_size = 32, .idle_timeout_ms = 0, .notification_policy = .per_connection });
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    const other = try endpoint.impl.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    const third = try endpoint.impl.create(44, endpoint.address(), psk, [_]u8{5} ** 32, [_]u8{6} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    var nodes: [3]subscriptions.Node = @splat(.{});
    signals.subscribe(endpoint.impl, p, &nodes[0]);
    signals.subscribe(endpoint.impl, other, &nodes[1]);
    signals.subscribe(endpoint.impl, third, &nodes[2]);
    defer for (&nodes) |*node| signals.unsubscribe(endpoint.impl, node);
    var sender = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, p.local.suite, .server, .{});
    defer sender.deinit();
    var frames: [4][1280]u8 = undefined;
    var packets: [4]Outgoing = undefined;
    for (messages, 0..) |message, index| {
        var arq: [wire.overhead + 5]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .window = 256, .sequence = @intCast(index), .length = @intCast(message.len) }).encode(arq[0..wire.overhead]);
        @memcpy(arq[wire.overhead..][0..message.len], message);
        const bytes = try sender.seal(&frames[index], if (datagrams) .oob else .data, if (datagrams) message else arq[0 .. wire.overhead + message.len]);
        packets[index] = .{ .address = endpoint.address(), .bytes = bytes };
    }
    if (invalid) packets[3] = .{ .address = endpoint.address(), .bytes = &.{0xff} };
    const count: usize = if (invalid) 4 else 3;
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try std.testing.expectEqual(count, try endpoint.impl.socket.sendMany(packets[0..count], deadline));
    var table = io.vtable.*;
    Probe.original = table.futexWake;
    Probe.word = &endpoint.impl.progress.raw;
    Probe.wakes = 0;
    table.futexWake = Probe.wake;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer endpoint.impl.io = io;
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    if (allocation_failure) p.datagrams.?.allocator = failing.allocator();
    defer if (allocation_failure) {
        p.datagrams.?.allocator = a;
    };
    const result = endpoint.poll(deadline);
    // Three encrypted packets publish one instance wake after the output scope,
    // followed by one receive handoff. The third connection remains asleep.
    try std.testing.expectEqual(@as(u32, 1), nodes[0].progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), nodes[1].progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), nodes[2].progress.load(.acquire));
    if (allocation_failure) {
        try std.testing.expectError(error.OutOfMemory, result);
        try std.testing.expectEqual(@as(usize, 2), Probe.wakes);
        try std.testing.expectEqual(@as(?u64, 0), p.keys.replay.last);
        return;
    }
    try std.testing.expect((try result) != null);
    try std.testing.expect(endpoint.stats().max_received_batch >= count);
    try std.testing.expectEqual(count, endpoint.stats().received_datagrams);
    try std.testing.expectEqual(@as(u64, @intFromBool(invalid)), endpoint.stats().invalid_packets);
    try std.testing.expectEqual(@as(usize, 2), Probe.wakes);
    for (messages) |expected| {
        if (datagrams) {
            try std.testing.expectEqualStrings(expected, p.datagrams.?.peek().?);
            p.datagrams.?.pop();
        } else {
            var out: [8]u8 = undefined;
            const n = try p.session.recv(&out);
            try std.testing.expectEqualStrings(expected, out[0..n]);
        }
    }
}
test "three authenticated stream packets produce one committed batch wake and one handoff wake" {
    try exercise(false, false, false);
}
test "mixed valid and invalid packets keep data and counters with one committed batch wake" {
    try exercise(false, true, false);
}
test "three authenticated OOB packets use the same committed batch notification" {
    try exercise(true, false, false);
}
test "allocation failure still publishes committed receive state before handoff" {
    try exercise(true, false, true);
}
