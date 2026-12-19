const std = @import("std");
const support = @import("test_support.zig");

test "limited stream exposes the exact timeout prefix and resumes within the rate bound" {
    for ([_]bool{ false, true }) |fec| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 1);
        defer backend.deinit();
        const io = backend.io();
        var pair = try support.Pair.init(io, support.options(fec, true, false));
        defer pair.deinit();
        var payload: [192]u8 = undefined;
        for (&payload, 0..) |*byte, index| byte.* = @truncate(index);
        const started = std.Io.Clock.awake.now(io).nanoseconds;
        try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1024, .burst_bytes = 64 });
        var committed: usize = 0;
        try std.testing.expectError(error.Timeout, pair.outgoing.writeWithDeadline(&payload, &committed, @import("../types.zig").deadline(io, .fromMilliseconds(10))));
        try std.testing.expectEqual(@as(usize, 64), committed);
        var first: [64]u8 = undefined;
        try support.read(&pair.incoming, &first);
        try std.testing.expectEqualSlices(u8, payload[0..64], &first);
        var rest: [128]u8 = undefined;
        var reader = try std.Io.concurrent(io, support.read, .{ &pair.incoming, &rest });
        defer reader.cancel(io) catch {};
        try pair.outgoing.writeWithDeadline(payload[64..], &committed, @import("../types.zig").deadline(io, .fromSeconds(2)));
        try std.testing.expectEqual(@as(usize, 128), committed);
        try reader.await(io);
        try std.testing.expectEqualSlices(u8, payload[64..], &rest);
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started >= 120 * std.time.ns_per_ms);
        const config = try pair.outgoing.writeRateLimit();
        try std.testing.expectEqual(@as(u64, 1024), config.bytes_per_second);
        try pair.outgoing.setWriteRateLimit(.{});
        try std.testing.expectEqual(@as(u64, 0), (try pair.outgoing.writeRateLimit()).bytes_per_second);
        try std.testing.expect(pair.client.impl.write_rates == null);
    }
}

test "message rate admission is atomic and empty messages consume no application credit" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, false, false));
    defer pair.deinit();
    const payload = [_]u8{7} ** 64;
    try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1024, .burst_bytes = 32 });
    try std.testing.expectError(error.RateBurstTooSmall, pair.outgoing.sendWithTimeout(&payload, .fromSeconds(1)));
    try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1024, .burst_bytes = 64 });
    try std.testing.expectEqual(payload.len, try pair.outgoing.sendWithTimeout(&payload, .fromSeconds(1)));
    var out: [64]u8 = undefined;
    try support.read(&pair.incoming, &out);
    try std.testing.expectEqualSlices(u8, &payload, &out);
    try std.testing.expectEqual(@as(usize, 0), try pair.outgoing.sendWithTimeout("", .fromSeconds(1)));
    try std.testing.expectEqual(@as(usize, 0), try pair.incoming.readWithTimeout(&out, .fromSeconds(1)));
}

test "a limited writer leaves other peers and datagrams active and disabling wakes it" {
    for ([_]u8{ 1, 4 }) |executors| {
        var backend = try support.Backend.initWithExecutors(support.allocator, executors);
        defer backend.deinit();
        const io = backend.io();
        var pair = try support.Pair.init(io, support.options(false, true, true));
        defer pair.deinit();
        try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1, .burst_bytes = 64 });
        const payload = [_]u8{3} ** 128;
        var writing: support.Write = .{ .connection = &pair.outgoing, .bytes = &payload };
        var writer = try std.Io.concurrent(io, support.Write.run, .{&writing});
        defer writer.cancel(io) catch {};
        var first: [64]u8 = undefined;
        try support.read(&pair.incoming, &first);
        try pair.outgoing.sendDatagramWithTimeout("free", .fromSeconds(1));
        var datagram: [16]u8 = undefined;
        const n = try pair.incoming.readDatagramWithTimeout(&datagram, .fromSeconds(1));
        try std.testing.expectEqualStrings("free", datagram[0..n]);
        var second = try pair.add();
        defer second.outgoing.abort();
        defer second.incoming.abort();
        try std.testing.expectEqual(@as(usize, 7), try second.outgoing.sendWithTimeout("healthy", .fromSeconds(1)));
        var healthy: [7]u8 = undefined;
        try support.read(&second.incoming, &healthy);
        try std.testing.expectEqualStrings("healthy", &healthy);
        const disabled = std.Io.Clock.awake.now(io).nanoseconds;
        try pair.outgoing.setWriteRateLimit(.{});
        try writer.await(io);
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - disabled < std.time.ns_per_s);
        try std.testing.expectEqual(payload.len, writing.committed);
        var remaining: [64]u8 = undefined;
        try support.read(&pair.incoming, &remaining);
        try std.testing.expectEqualSlices(u8, payload[64..], &remaining);
    }
}

test "independent limited peers retain credit when another limit is removed or rejected" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, false));
    defer pair.deinit();
    var second = try pair.add();
    defer second.outgoing.abort();
    defer second.incoming.abort();
    try pair.outgoing.setWriteRateLimit(.{ .bytes_per_second = 1, .burst_bytes = 64 });
    try second.outgoing.setWriteRateLimit(.{ .bytes_per_second = 2, .burst_bytes = 64 });
    const payload = [_]u8{5} ** 64;
    var out: [64]u8 = undefined;
    try std.testing.expectEqual(payload.len, try pair.outgoing.sendWithTimeout(&payload, .fromSeconds(1)));
    try support.read(&pair.incoming, &out);
    try std.testing.expectEqual(payload.len, try second.outgoing.sendWithTimeout(&payload, .fromSeconds(1)));
    try support.read(&second.incoming, &out);
    try pair.outgoing.setWriteRateLimit(.{});
    try std.testing.expect(pair.client.impl.write_rates != null);
    try std.testing.expectEqual(@as(u64, 2), (try second.outgoing.writeRateLimit()).bytes_per_second);
    try std.testing.expectError(error.InvalidRateLimit, second.outgoing.setWriteRateLimit(.{ .burst_bytes = 64 }));
    try std.testing.expectError(error.Timeout, second.outgoing.sendWithTimeout("x", .fromMilliseconds(20)));
    try std.testing.expectEqual(@as(usize, 1), try pair.outgoing.sendWithTimeout("x", .fromSeconds(1)));
    var byte: [1]u8 = undefined;
    try support.read(&pair.incoming, &byte);
    try second.outgoing.setWriteRateLimit(.{});
    try std.testing.expect(pair.client.impl.write_rates == null);
}
