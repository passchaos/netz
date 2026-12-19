const std = @import("std");
const support = @import("../rates/test_support.zig");
const types = @import("../types.zig");

fn queued(pair: *support.Pair) !void {
    const deadline = types.deadline(pair.client.impl.io, .fromSeconds(1));
    while (true) {
        const ready = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.session.peekSize() != null;
        };
        if (ready) return;
        _ = try pair.client.poll(deadline);
    }
}
test "ready reliable read publishes consumption and direction release once" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, false, false));
    defer pair.deinit();
    _ = try pair.incoming.sendWithTimeout("ready", .fromSeconds(1));
    try queued(&pair);
    const before = pair.client.impl.generation;
    var bytes: [5]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 5), try pair.outgoing.readWithTimeout(&bytes, .fromSeconds(1)));
    try std.testing.expectEqualStrings("ready", &bytes);
    try std.testing.expectEqual(@as(u64, 1), pair.client.impl.generation -% before);
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    try std.testing.expect(!peer.read_busy);
}
test "ready partial stream reads release their direction in the same publication" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(true, true, false));
    defer pair.deinit();
    _ = try pair.incoming.sendWithTimeout("abcdef", .fromSeconds(1));
    try queued(&pair);
    var result: [6]u8 = undefined;
    for (0..3) |i| {
        const before = pair.client.impl.generation;
        try std.testing.expectEqual(@as(usize, 2), try pair.outgoing.readWithTimeout(result[i * 2 ..][0..2], .fromSeconds(1)));
        try std.testing.expectEqual(@as(u64, 1), pair.client.impl.generation -% before);
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        try std.testing.expect(!peer.read_busy);
    }
    try std.testing.expectEqualStrings("abcdef", &result);
}
test "undersized message reads release ownership without consuming the queued message" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, false, false));
    defer pair.deinit();
    _ = try pair.incoming.sendWithTimeout("message", .fromSeconds(1));
    try queued(&pair);
    var small: [1]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, pair.outgoing.readWithTimeout(&small, .fromSeconds(1)));
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    try std.testing.expect(!peer.read_busy);
    var bytes: [7]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 7), try pair.outgoing.readWithTimeout(&bytes, .fromSeconds(1)));
    try std.testing.expectEqualStrings("message", &bytes);
}
fn readOne(connection: *support.runtime.Connection, bytes: *[1]u8) !usize {
    return connection.readWithTimeout(bytes, .fromSeconds(1));
}
test "publishing read completion wakes a second reader waiting for the same direction" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(true, false, false));
    defer pair.deinit();
    var first_byte: [1]u8 = undefined;
    var second_byte: [1]u8 = undefined;
    var first = try std.Io.concurrent(io, readOne, .{ &pair.outgoing, &first_byte });
    errdefer _ = first.cancel(io) catch 0;
    const deadline = types.deadline(io, .fromSeconds(1));
    while (true) {
        const busy = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.read_busy;
        };
        if (busy) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline.raw.nanoseconds) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
    var second = try std.Io.concurrent(io, readOne, .{ &pair.outgoing, &second_byte });
    errdefer _ = second.cancel(io) catch 0;
    _ = try pair.incoming.sendWithTimeout("a", .fromSeconds(1));
    _ = try pair.incoming.sendWithTimeout("b", .fromSeconds(1));
    try std.testing.expectEqual(@as(usize, 1), try first.await(io));
    try std.testing.expectEqual(@as(usize, 1), try second.await(io));
    try std.testing.expectEqualStrings("a", &first_byte);
    try std.testing.expectEqualStrings("b", &second_byte);
}
