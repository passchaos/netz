const std = @import("std");
const Session = @import("../session.zig").Session;
const wire = @import("../wire.zig");

const Capture = struct {
    sequences: [32]u32 = undefined,
    count: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        var offset: usize = 0;
        while (offset < bytes.len) {
            const header = try wire.Header.decode(bytes[offset..]);
            if (header.command == .push) {
                try std.testing.expect(self.count < self.sequences.len);
                self.sequences[self.count] = header.sequence;
                self.count += 1;
            }
            offset += wire.overhead + header.length;
        }
    }
    fn session(self: *@This(), early: bool, window: u16) !Session {
        return Session.init(std.testing.allocator, 42, .{
            .mtu = 200,
            .send_window = window,
            .interval_ms = 10,
            .nodelay = 1,
            .fast_resend = 2,
            .congestion_control = false,
            .early_retransmit = early,
        }, .{ .context = self, .send = send });
    }
};
fn acknowledge(session: *Session, sequence: u32, timestamp: u32, now: u32) !void {
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .ack, .window = 128, .sequence = sequence, .timestamp = timestamp }).encode(&bytes);
    try session.inputAt(&bytes, now);
}

test "one gap ACK retries a full send window once until RTO including clock wrap" {
    for ([_]u32{ 0, std.math.maxInt(u32) - 25 }) |start| {
        var capture: Capture = .{};
        var session = try capture.session(true, 2);
        defer session.deinit();
        try session.update(start);
        try session.send("a");
        try session.send("b");
        try session.send("c");
        try session.flush();
        try std.testing.expectEqualSlices(u32, &.{ 0, 1 }, capture.sequences[0..capture.count]);
        try acknowledge(&session, 1, start, start +% 11);
        try session.update(start +% 11);
        try std.testing.expectEqual(@as(usize, 2), capture.count);
        try session.update(start +% 20);
        try std.testing.expectEqual(start +% 26, session.check(start +% 20));
        try session.update(start +% 26);
        try std.testing.expectEqualSlices(u32, &.{ 0, 1, 0 }, capture.sequences[0..capture.count]);
        try std.testing.expectEqual(@as(usize, 1), session.send_queue.items.len);
        try std.testing.expectEqual(std.math.maxInt(u32), session.send_buffer.items[0].fast_acks);
        const deadline = session.send_buffer.items[0].resend_at;
        for (27..31) |elapsed| {
            // Even freshly stamped duplicates in the transmitted range must
            // not trigger another fast/early retry before the RTO.
            try acknowledge(&session, 1, start +% 26, start +% @as(u32, @intCast(elapsed)));
            try session.flush();
        }
        for ([_]u32{ 30, 40, 50 }) |elapsed| try session.update(start +% elapsed);
        try session.update(deadline -% 1);
        try std.testing.expectEqual(@as(usize, 3), capture.count);
        try std.testing.expectEqual(deadline, session.check(deadline -% 1));
        try session.update(deadline);
        try std.testing.expectEqual(@as(usize, 4), capture.count);
        try std.testing.expectEqual(@as(u32, 0), session.send_buffer.items[0].fast_acks);
        try std.testing.expectEqual(@as(u64, 1), session.stats.fast_retransmits);
        try std.testing.expectEqual(@as(u64, 1), session.stats.timeout_retransmits);
    }
}
test "newly admitted data suppresses an early retry until a later flush" {
    var capture: Capture = .{};
    var session = try capture.session(true, 3);
    defer session.deinit();
    try session.update(0);
    try session.send("a");
    try session.send("b");
    try session.flush();
    try acknowledge(&session, 1, 0, 11);
    session.current = 26;
    try session.send("c");
    try session.flush();
    try std.testing.expectEqualSlices(u32, &.{ 0, 1, 2 }, capture.sequences[0..capture.count]);
    try session.flush();
    try std.testing.expectEqualSlices(u32, &.{ 0, 1, 2, 0 }, capture.sequences[0..capture.count]);
}
test "disabled early policy keeps ordinary threshold and repeated fast retries" {
    var capture: Capture = .{};
    var session = try capture.session(false, 3);
    defer session.deinit();
    try session.update(0);
    try session.send("a");
    try session.send("b");
    try session.flush();
    try acknowledge(&session, 1, 0, 11);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    try acknowledge(&session, 1, 0, 11);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 3), capture.count);
    // A genuinely later transmitted segment supplies fresh ACK timestamps.
    session.current = 12;
    try session.send("c");
    try session.flush();
    for (13..15) |elapsed| try acknowledge(&session, 2, 12, @intCast(elapsed));
    try session.flush();
    try std.testing.expectEqual(@as(usize, 5), capture.count);
    try std.testing.expectEqual(@as(u32, 0), session.send_buffer.items[0].fast_acks);
}
test "early retries respect disabled fast resend and retry limits without suppressing RTO" {
    var capture: Capture = .{};
    var session = try capture.session(true, 2);
    defer session.deinit();
    try session.update(0);
    try session.send("a");
    try session.send("b");
    try session.flush();
    session.config.fast_resend = 0;
    try acknowledge(&session, 1, 0, 10);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    session.config.fast_resend = 2;
    session.config.fast_limit = 1;
    session.current = 26;
    try session.flush();
    try std.testing.expectEqual(@as(usize, 3), capture.count);
    const deadline = session.send_buffer.items[0].resend_at;
    session.current = deadline;
    try session.flush();
    try std.testing.expectEqual(@as(usize, 4), capture.count);
    for (1..4) |elapsed| try acknowledge(&session, 1, deadline, deadline +% @as(u32, @intCast(elapsed)));
    session.current = deadline +% 26;
    try session.flush();
    try std.testing.expectEqual(@as(usize, 4), capture.count);
    try std.testing.expectEqual(@as(u64, 1), session.stats.timeout_retransmits);
}
test "ACK progress cancels a gap deadline before any retry is sent" {
    var capture: Capture = .{};
    var session = try capture.session(true, 2);
    defer session.deinit();
    try session.update(0);
    try session.send("a");
    try session.send("b");
    try session.flush();
    try acknowledge(&session, 1, 0, 11);
    try session.update(11);
    try acknowledge(&session, 0, 0, 19);
    try session.update(20);
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    try std.testing.expectEqual(@as(usize, 0), session.pendingSend());
    try std.testing.expectEqual(@as(u32, 30), session.check(20));
    try std.testing.expectEqual(@as(u64, 0), session.stats.fast_retransmits);
}
test "unmatched and future-time ACKs cannot arm an unsampled gap retry" {
    var capture: Capture = .{};
    var session = try capture.session(true, 2);
    defer session.deinit();
    try session.update(0);
    try session.send("a");
    try session.send("b");
    try session.flush();
    try acknowledge(&session, 123, 0, 11);
    try session.update(11);
    try std.testing.expect(!session.rtt_sampled);
    try std.testing.expectEqual(@as(u32, 20), session.check(11));
    try acknowledge(&session, 1, 1000, 12);
    try acknowledge(&session, 1, 1000, 13);
    try session.update(20);
    try std.testing.expect(!session.rtt_sampled);
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    try std.testing.expectEqual(@as(usize, 1), session.pendingSend());
    try std.testing.expectEqual(@as(u32, 30), session.check(20));
}
test "RTO deadline wakes update before periodic flush without an RTT sample" {
    var capture: Capture = .{};
    var session = try capture.session(true, 2);
    defer session.deinit();
    session.config.fast_resend = 0;
    try session.update(0);
    try session.update(5);
    try session.send("a");
    try session.flush();
    var now: u32 = 10;
    while (now <= 200) : (now += 10) try session.update(now);
    try std.testing.expectEqual(@as(u32, 205), session.check(200));
    try session.update(205);
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    try std.testing.expectEqual(@as(u64, 1), session.stats.timeout_retransmits);
}
test "lower-layer grace delays stable gap recovery independently of RTT variance" {
    for ([_]u16{ 0, 10 }) |grace| {
        var capture: Capture = .{};
        var session = try capture.session(true, 2);
        defer session.deinit();
        session.config.reorder_grace_ms = grace;
        try session.update(0);
        try session.send("a");
        try session.send("b");
        try session.flush();
        session.smoothed_rtt = 20;
        session.rtt_variance = 0;
        session.rtt_sampled = true;
        session.minimum_rtt_ms = 20;
        try acknowledge(&session, 1, 0, 20);
        try session.update(20);
        try std.testing.expectEqual(@as(usize, if (grace == 0) 3 else 2), capture.count);
        if (grace > 0) {
            try session.update(29);
            try std.testing.expectEqual(@as(usize, 2), capture.count);
            try std.testing.expectEqual(@as(u32, 30), session.check(29));
            try session.update(30);
            try std.testing.expectEqual(@as(usize, 3), capture.count);
        }
    }
    try std.testing.expectError(error.InvalidConfig, Session.init(std.testing.allocator, 42, .{ .reorder_grace_ms = 5001 }, .{ .send = Capture.send }));
}
test "measured jitter above a clock tick reserves an interval for reordered ACK progress" {
    for ([_]u32{ 0, 1, 2 }) |variance| {
        var capture: Capture = .{};
        var session = try capture.session(true, 2);
        defer session.deinit();
        try session.update(0);
        try session.send("a");
        try session.send("b");
        try session.flush();
        session.smoothed_rtt = 20;
        session.rtt_variance = variance;
        session.rtt_sampled = true;
        session.minimum_rtt_ms = 20;
        try acknowledge(&session, 1, 0, 20 + variance);
        try session.update(20 + variance);
        if (variance == 0) {
            try std.testing.expectEqual(@as(usize, 3), capture.count);
            continue;
        }
        const deadline: u32 = if (variance == 1) 23 else 30;
        try std.testing.expectEqual(@as(usize, 2), capture.count);
        try std.testing.expectEqual(deadline, session.check(20 + variance));
        try session.update(deadline - 1);
        try std.testing.expectEqual(@as(usize, 2), capture.count);
        try session.update(deadline);
        try std.testing.expectEqual(@as(usize, 3), capture.count);
    }
}
test "validated RTT growth extends an in-flight timeout consistently across check and update" {
    var capture: Capture = .{};
    var session = try capture.session(true, 2);
    defer session.deinit();
    session.config.fast_resend = 0;
    session.config.minimum_rto_ms = 10;
    session.smoothed_rtt = 10;
    session.rtt_variance = 0;
    session.rtt_sampled = true;
    session.minimum_rtt_ms = 10;
    session.rx_rto = 20;
    try session.update(0);
    try session.update(5);
    try session.send("a");
    try session.send("b");
    try session.flush();
    try session.update(10);
    try session.update(20);
    try acknowledge(&session, 1, 5, 24);
    try std.testing.expectEqual(@as(u32, 21), session.rx_rto);
    try std.testing.expectEqual(@as(u32, 25), session.send_buffer.items[0].resend_at);
    try session.update(25);
    try std.testing.expectEqual(@as(usize, 2), capture.count);
    try std.testing.expectEqual(@as(u32, 26), session.check(25));
    try session.update(26);
    try std.testing.expectEqual(@as(usize, 3), capture.count);
    try std.testing.expectEqual(@as(u64, 1), session.stats.timeout_retransmits);
}
test "validated RTT floor distinguishes persistent delay inflation from stable one-tick jitter" {
    for ([_]u16{ 20, 25 }) |minimum| {
        var capture: Capture = .{};
        var session = try capture.session(true, 2);
        defer session.deinit();
        session.smoothed_rtt = 25;
        session.rtt_variance = 1;
        session.rtt_sampled = true;
        session.minimum_rtt_ms = minimum;
        session.rx_rto = 35;
        try session.update(0);
        try session.send("a");
        try session.send("b");
        try session.flush();
        try acknowledge(&session, 1, 0, 26);
        try session.update(26);
        const deadline: u32 = if (minimum == 20) 34 else 28;
        try std.testing.expectEqual(minimum, session.minimum_rtt_ms);
        try std.testing.expectEqual(deadline, session.check(26));
        try session.update(deadline - 1);
        try std.testing.expectEqual(@as(usize, 2), capture.count);
        try session.update(deadline);
        try std.testing.expectEqual(@as(usize, 3), capture.count);
    }
}
