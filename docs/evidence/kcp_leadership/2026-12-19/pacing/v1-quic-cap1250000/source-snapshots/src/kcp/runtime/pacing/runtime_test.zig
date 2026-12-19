//! Drive real encrypted UDP, paced FEC, key changes and peer-local cancellation.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const types = @import("../types.zig");
const Transfer = struct {
    connection: *support.runtime.Connection,
    payload: []const u8,
    pub fn run(self: *Transfer) anyerror!void {
        var writer: support.Write = .{ .connection = self.connection, .bytes = self.payload };
        try writer.run();
        if (writer.committed != self.payload.len) return error.PartialWrite;
        var receipt: [1]u8 = undefined;
        try support.read(self.connection, &receipt);
        if (receipt[0] != 0x55) return error.BadReceipt;
    }
};
test "pacing delivers encrypted bulk and FEC across key updates within its wire budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |fec| {
        var options = support.options(fec, true, true);
        options.congestion_control = true;
        options.congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 128 };
        options.pacing = .{ .enabled = true, .max_bytes_per_second = 1_250_000 };
        var pair = try support.Pair.init(backend.io(), options);
        defer pair.deinit();
        var initial: u64 = 0;
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            peer.keys.limits.packets = 8;
            initial = peer.pacer.?.charged_bytes;
        }
        const payload = [_]u8{17} ** 65_536;
        var transfer: Transfer = .{ .connection = &pair.outgoing, .payload = &payload };
        const started = types.nowNs(backend.io());
        var task = try std.Io.concurrent(backend.io(), Transfer.run, .{&transfer});
        errdefer task.cancel(backend.io()) catch {};
        var received: [payload.len]u8 = undefined;
        try support.read(&pair.incoming, &received);
        try std.testing.expectEqualSlices(u8, &payload, &received);
        try std.testing.expectEqual(@as(usize, 1), try pair.incoming.sendWithTimeout(&.{0x55}, .fromSeconds(5)));
        try task.await(backend.io());
        const finished = types.nowNs(backend.io());
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const paced = peer.pacer.?;
        try std.testing.expect(paced.sent > 10);
        try std.testing.expect(paced.peak <= options.pacing.queue_packets);
        const sent = @as(u128, paced.charged_bytes - initial) * std.time.ns_per_s;
        const allowed = @as(u128, options.pacing.burst_packets) * peer.out.len * std.time.ns_per_s + @as(u128, options.pacing.max_bytes_per_second) * (finished - started);
        try std.testing.expect(sent <= allowed);
        try std.testing.expect(peer.keys.tx.epoch > 0);
    }
}
test "pacing abort releases queued data and another peer still completes" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.congestion_control = true;
    options.congestion_startup = .{ .initial_window = 128, .slow_start_threshold = 128 };
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 64_000 };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    const payload = [_]u8{17} ** 65_536;
    var transfer: Transfer = .{ .connection = &pair.outgoing, .payload = &payload };
    var task = try std.Io.concurrent(backend.io(), Transfer.run, .{&transfer});
    errdefer task.cancel(backend.io()) catch {};
    const until = types.nowNs(backend.io()) + std.time.ns_per_s;
    while (true) {
        var guard = pair.client.impl.lock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const queued = peer.pacer.?.count > 0;
        guard.unlock();
        if (queued) break;
        if (types.nowNs(backend.io()) >= until) return error.NoQueuedPacingData;
        try std.Io.sleep(backend.io(), .fromMilliseconds(1), .awake);
    }
    var another = try pair.add();
    defer another.outgoing.abort();
    defer another.incoming.abort();
    try std.testing.expectEqual(@as(usize, 4), try another.outgoing.sendWithTimeout("live", .fromSeconds(5)));
    var output: [4]u8 = undefined;
    try support.read(&another.incoming, &output);
    try std.testing.expectEqualStrings("live", &output);
    pair.outgoing.abort();
    try std.testing.expectError(error.ConnectionClosed, task.await(backend.io()));
}

test "pacing stale retransmission wake does not keep an idle UDP peer armed" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.idle_timeout_ms = 0;
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const now_ns = types.nowNs(backend.io());
    peer.pacer.?.blocked_ns = now_ns - 1;
    try peer.tick(now_ns / std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u64, 0), peer.pacer.?.blocked_ns);
    try std.testing.expectEqual(std.math.maxInt(u64), peer.next(now_ns / std.time.ns_per_ms));
}
