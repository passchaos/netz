//! First-flight limits, ACK progress and recovery exercise the real ARQ engine.
const std = @import("std");
const Session = @import("../session.zig").Session;
const wire = @import("../wire.zig");
const allocator = std.testing.allocator;

const Sink = struct {
    pushes: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(context.?));
        var offset: usize = 0;
        while (offset < bytes.len) {
            const header = try wire.Header.decode(bytes[offset..]);
            if (header.command == .push) self.pushes += 1;
            offset += wire.overhead + header.length;
        }
    }
};
fn create(a: std.mem.Allocator, sink: *Sink) !Session {
    return Session.init(a, 7, .{ .mtu = 100, .send_window = 16, .receive_window = 128, .interval_ms = 10, .nodelay = 1, .stream = true }, .{ .context = sink, .send = Sink.send });
}
test "congestion startup retains raw ikcp defaults and first-flight behavior" {
    var sink: Sink = .{};
    var session = try create(allocator, &sink);
    defer session.deinit();
    try std.testing.expectEqual(@as(u32, 0), session.cwnd);
    try std.testing.expectEqual(@as(u32, 2), session.ssthresh);
    try session.send(&([_]u8{17} ** (16 * 76)));
    try session.update(0);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 1), sink.pushes);
}
test "congestion startup controls first flight and grows only on fresh ACK progress" {
    var sink: Sink = .{};
    var session = try create(allocator, &sink);
    defer session.deinit();
    try session.send(&([_]u8{17} ** (16 * 76)));
    try session.setCongestionStartup(.{ .initial_window = 10, .slow_start_threshold = 64 });
    try session.update(0);
    try std.testing.expectEqual(@as(usize, 10), sink.pushes);
    try session.update(20);
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 7, .command = .ack, .fragment = 0, .window = 128, .timestamp = 0, .sequence = 0, .unacknowledged = 1, .length = 0 }).encode(&bytes);
    try session.input(&bytes);
    try std.testing.expectEqual(@as(u32, 11), session.cwnd);
    try std.testing.expectEqual(@as(u32, 64), session.ssthresh);
    try session.input(&bytes);
    try std.testing.expectEqual(@as(u32, 11), session.cwnd);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 12), sink.pushes);
}
test "congestion startup still obeys remote flow control and timeout recovery" {
    var sink: Sink = .{};
    var session = try create(allocator, &sink);
    defer session.deinit();
    session.remote_window = 4;
    try session.setCongestionStartup(.{ .initial_window = 10, .slow_start_threshold = 64 });
    try session.send(&([_]u8{17} ** (16 * 76)));
    try session.update(0);
    try std.testing.expectEqual(@as(usize, 4), sink.pushes);
    try session.update(200);
    try std.testing.expect(session.stats.timeout_retransmits > 0);
    try std.testing.expectEqual(@as(u32, 1), session.cwnd);
    try std.testing.expectEqual(@as(u32, 5), session.ssthresh);
    try std.testing.expectEqual(@as(u64, 76), session.increment);
}
test "configured startup retains fast-loss window reduction" {
    var sink: Sink = .{};
    var session = try create(allocator, &sink);
    defer session.deinit();
    try session.setTiming(1, 10, 2, true);
    try session.setCongestionStartup(.{ .initial_window = 10, .slow_start_threshold = 64 });
    try session.send(&([_]u8{17} ** (16 * 76)));
    try session.update(0);
    try std.testing.expectEqual(@as(usize, 10), sink.pushes);
    var bytes: [wire.overhead]u8 = undefined;
    for ([_]u32{ 1, 2 }) |sequence| {
        (wire.Header{ .conv = 7, .command = .ack, .window = 128, .timestamp = 0, .sequence = sequence, .unacknowledged = 0 }).encode(&bytes);
        try session.inputAt(&bytes, 10);
    }
    try session.update(10);
    try std.testing.expectEqual(@as(u64, 1), session.stats.fast_retransmits);
    try std.testing.expectEqual(@as(u64, 0), session.stats.timeout_retransmits);
    try std.testing.expectEqual(@as(u32, 5), session.ssthresh);
    try std.testing.expectEqual(@as(u32, 7), session.cwnd);
    try std.testing.expectEqual(@as(u64, 7 * 76), session.increment);
}
test "congestion startup is allocation-free and rejects invalid or late resets atomically" {
    var failing = std.testing.FailingAllocator.init(allocator, .{});
    var sink: Sink = .{};
    var session = try create(failing.allocator(), &sink);
    defer session.deinit();
    try session.send("queued");
    const pointer = session.packet_buffer.ptr;
    const allocations = failing.alloc_index;
    failing.fail_index = allocations;
    try std.testing.expectError(error.InvalidCongestionStartup, session.setCongestionStartup(.{ .initial_window = 0 }));
    try std.testing.expectError(error.InvalidCongestionStartup, session.setCongestionStartup(.{ .initial_window = 17 }));
    try std.testing.expectError(error.InvalidCongestionStartup, session.setCongestionStartup(.{ .slow_start_threshold = 1 }));
    try std.testing.expectEqual(@as(u32, 0), session.cwnd);
    try session.setCongestionStartup(.{ .initial_window = 10, .slow_start_threshold = 64 });
    try std.testing.expectEqual(allocations, failing.alloc_index);
    try std.testing.expectEqual(pointer, session.packet_buffer.ptr);
    try std.testing.expectEqualStrings("queued", session.send_queue.items[0].data);
    failing.fail_index = std.math.maxInt(usize);
    try session.update(0);
    try std.testing.expectError(error.CongestionStartupBusy, session.setCongestionStartup(.{}));
    try std.testing.expectEqual(@as(u32, 10), session.cwnd);
    try std.testing.expectEqual(@as(u32, 64), session.ssthresh);
}
