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
