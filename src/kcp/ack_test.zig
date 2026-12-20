const std = @import("std");
const kcp = @import("mod.zig");
const a = std.testing.allocator;
const Sink = struct {
    count: usize = 0,
    fail: bool = false,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(context.?));
        if (self.fail) return error.Unavailable;
        var offset: usize = 0;
        while (offset < bytes.len) : (offset += 24) {
            const header = try kcp.wire.Header.decode(bytes[offset..]);
            try std.testing.expectEqual(kcp.wire.Command.ack, header.command);
            try std.testing.expectEqual(@as(u32, 0), header.length);
            self.count += 1;
        }
    }
};
fn push(sequence: u32) [24]u8 {
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = sequence, .timestamp = 10 }).encode(&packet);
    return packet;
}
test "immediate ACK before update preserves queued data and retransmit state" {
    var sink: Sink = .{};
    var s = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 1 }, .{ .context = &sink, .send = Sink.emit });
    defer s.deinit();
    try s.send("queued");
    try s.inputAt(&push(0), 100);
    try std.testing.expectEqual(@as(usize, 1), sink.count);
    try std.testing.expectEqual(@as(usize, 1), s.send_queue.items.len);
    try std.testing.expectEqual(@as(usize, 0), s.send_buffer.items.len);
    try std.testing.expectEqual(@as(u32, 0), s.send_next);
    try std.testing.expectEqual(@as(u64, 0), s.stats.segments_sent);
}
test "batch ACK honors count and first-arrival deadline across clock wrap" {
    var sink: Sink = .{};
    var s = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 3, .ack_max_delay_ms = 3 }, .{ .context = &sink, .send = Sink.emit });
    defer s.deinit();
    try s.update(0xfffffffe);
    try s.inputAt(&push(0), 0xfffffffe);
    try std.testing.expectEqual(@as(u32, 1), s.check(0xfffffffe));
    try s.inputAt(&push(1), 0xffffffff);
    try std.testing.expectEqual(@as(u32, 1), s.check(0xffffffff));
    try s.update(0);
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try s.update(1);
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expectEqual(@as(?u32, null), s.ack_due_at);
    try s.inputAt(&push(2), 2);
    try s.inputAt(&push(3), 2);
    try s.inputAt(&push(4), 2);
    try std.testing.expectEqual(@as(usize, 5), sink.count);
}
test "out of order and duplicate segments trigger prompt ACK" {
    var sink: Sink = .{};
    var s = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 16, .ack_max_delay_ms = 5, .ack_on_reorder = true }, .{ .context = &sink, .send = Sink.emit });
    defer s.deinit();
    try s.inputAt(&push(0), 10);
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try s.inputAt(&push(2), 11);
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try s.inputAt(&push(0), 12);
    try std.testing.expectEqual(@as(usize, 3), sink.count);
}
test "batched ACK flush retains per-arrival cumulative progress" {
    const Capture = struct {
        bytes: [256]u8 = undefined,
        len: usize = 0,
        fn emit(context: ?*anyopaque, packet: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expect(packet.len <= self.bytes.len);
            @memcpy(self.bytes[0..packet.len], packet);
            self.len = packet.len;
        }
    };
    for ([_]bool{ false, true }) |periodic| {
        var capture: Capture = .{};
        var s = try kcp.Session.init(a, 42, .{ .interval_ms = 10, .ack_flush_threshold = 16, .ack_max_delay_ms = 10 }, .{ .context = &capture, .send = Capture.emit });
        defer s.deinit();
        try s.update(0);
        for (0..3) |i| try s.inputAt(&push(@intCast(i)), 1 + @as(u32, @intCast(i)));
        try std.testing.expectEqual(@as(usize, 3), s.acks.items.len);
        try std.testing.expectEqual(@as(usize, 0), capture.len);
        if (periodic) {
            // The ordinary flush runs before the delayed ACK deadline.
            try s.update(10);
        } else {
            try s.flushAcks();
        }
        try std.testing.expectEqual(@as(usize, 3 * kcp.wire.overhead), capture.len);
        for (0..3) |i| {
            const header = try kcp.wire.Header.decode(capture.bytes[i * kcp.wire.overhead ..][0..kcp.wire.overhead]);
            try std.testing.expectEqual(kcp.wire.Command.ack, header.command);
            try std.testing.expectEqual(@as(u32, @intCast(i)), header.sequence);
            try std.testing.expectEqual(@as(u32, @intCast(i + 1)), header.unacknowledged);
            try std.testing.expectEqual(@as(u32, 10), header.timestamp);
        }
    }
}
test "failed immediate ACK is retained and retry does not transmit data" {
    var sink: Sink = .{ .fail = true };
    var s = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 1 }, .{ .context = &sink, .send = Sink.emit });
    defer s.deinit();
    try s.send("queued");
    try std.testing.expectError(error.Unavailable, s.inputAt(&push(0), 50));
    try std.testing.expectEqual(@as(usize, 1), s.acks.items.len);
    try std.testing.expectEqual(@as(?u32, 50), s.ack_due_at);
    sink.fail = false;
    try s.flushAcks();
    try std.testing.expectEqual(@as(usize, 1), sink.count);
    try std.testing.expectEqual(@as(usize, 1), s.send_queue.items.len);
    try std.testing.expectEqual(@as(u64, 0), s.stats.timeout_retransmits);
}
