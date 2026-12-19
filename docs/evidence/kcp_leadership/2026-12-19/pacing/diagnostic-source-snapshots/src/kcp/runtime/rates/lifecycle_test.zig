const std = @import("std");
const support = @import("test_support.zig");

test "cancellation abort and shutdown interrupt a rate wait and preserve its prefix" {
    for (0..4) |mode| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 1);
        defer backend.deinit();
        const io = backend.io();
        var pair = try support.Pair.init(io, support.options(false, true, false));
        defer pair.deinit();
        try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1, .burst_bytes = 64 });
        const payload = [_]u8{8} ** 128;
        var writing: support.Write = .{ .connection = &pair.outgoing, .bytes = &payload };
        var writer = try std.Io.concurrent(io, support.Write.run, .{&writing});
        defer writer.cancel(io) catch {};
        var first: [64]u8 = undefined;
        try support.read(&pair.incoming, &first);
        const started = std.Io.Clock.awake.now(io).nanoseconds;
        switch (mode) {
            0 => try std.testing.expectError(error.Canceled, writer.cancel(io)),
            1 => {
                pair.outgoing.abort();
                try std.testing.expectError(error.ConnectionClosed, writer.await(io));
            },
            2 => {
                pair.client.shutdown();
                try std.testing.expectError(error.EndpointClosed, writer.await(io));
            },
            else => {
                try pair.incoming.closeWithTimeout(.fromSeconds(1));
                try std.testing.expectError(error.ConnectionClosed, writer.await(io));
            },
        }
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started < std.time.ns_per_s);
        try std.testing.expectEqual(@as(usize, 64), writing.committed);
    }
}

test "failed output charges its accepted prefix before a retry" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(false, true, false));
    defer pair.deinit();
    try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1, .burst_bytes = 64 });
    const Probe = struct {
        var owner: *@import("../owner.zig").Impl = undefined;
        var original: *const fn (?*anyopaque, *const u32, u32) void = undefined;
        fn wake(userdata: ?*anyopaque, ptr: *const u32, maximum: u32) void {
            if (ptr == &owner.progress.raw) owner.operation_deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = 0 } };
            original(userdata, ptr, maximum);
        }
    };
    Probe.owner = pair.client.impl;
    var table = io.vtable.*;
    Probe.original = table.futexWake;
    table.futexWake = Probe.wake;
    pair.client.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer pair.client.impl.io = io;
    var committed: usize = 0;
    const payload = [_]u8{6} ** 64;
    const result = pair.outgoing.writeWithDeadline(&payload, &committed, @import("../types.zig").deadline(io, .fromSeconds(1)));
    pair.client.impl.io = io;
    try std.testing.expectError(error.Timeout, result);
    try std.testing.expectEqual(payload.len, committed);
    try std.testing.expectError(error.Timeout, pair.outgoing.sendWithTimeout("x", .fromMilliseconds(20)));
}

test "failed rate storage allocation leaves an unlimited connection unchanged" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, false));
    defer pair.deinit();
    for (0..2) |index| {
        var failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = index });
        const original = pair.client.impl.allocator;
        pair.client.impl.allocator = failing.allocator();
        const result = pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 64 });
        pair.client.impl.allocator = original;
        try std.testing.expectError(error.OutOfMemory, result);
        try std.testing.expectEqual(@as(u64, 0), (try pair.outgoing.writeRateLimit()).bytes_per_second);
        try std.testing.expect(pair.client.impl.write_rates == null);
    }
}

test "rate settings follow instance lifetime and stale handles cannot configure a reused ID" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const runtime = support.runtime;
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const original = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var stale: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = original.instance };
    try stale.setWriteRateLimit(.{ .bytes_per_second = 128 });
    stale.abort();
    try std.testing.expect(endpoint.impl.write_rates == null);
    const replacement = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, .{}, .{}, false);
    var current: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = replacement.instance };
    try std.testing.expectError(error.ConnectionClosed, stale.setWriteRateLimit(.{ .bytes_per_second = 1 }));
    try std.testing.expectError(error.ConnectionClosed, stale.writeRateLimit());
    try std.testing.expectEqual(@as(u64, 0), (try current.writeRateLimit()).bytes_per_second);
}
