//! Delay-aware congestion probing, RTO cushion and packet-buffer state retention.
const std = @import("std");
const Session = @import("../session.zig").Session;
const adaptive = @import("adaptive.zig");
const wire = @import("../wire.zig");
const allocator = std.testing.allocator;

fn discard(_: ?*anyopaque, _: []const u8) !void {}

fn session(a: std.mem.Allocator) !Session {
    return Session.init(a, 42, .{ .mtu = 100, .send_window = 128, .interval_ms = 10, .nodelay = 1 }, .{ .send = discard });
}

fn acknowledge(s: *Session, sequence: u32, sent: u32, now: u32) !void {
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{
        .conv = 42,
        .command = .ack,
        .sequence = sequence,
        .unacknowledged = sequence +% 1,
        .timestamp = sent,
        .window = 128,
    }).encode(&bytes);
    try s.inputAt(&bytes, now);
}

test "timeouts in one flight preserve its threshold and old ACKs cannot regrow the window" {
    for ([_]u32{ 0, std.math.maxInt(u32) - 1 }) |base| {
        var s = try session(allocator);
        defer s.deinit();
        s.send_next = base;
        s.send_una = base;
        s.cwnd = 16;
        s.increment = @as(u64, s.cwnd) * s.mss();
        s.rx_rto = 30;
        s.minimum_rtt_ms = 20;
        s.smoothed_rtt = 60;
        s.rtt_sampled = true;
        try s.send("a");
        try s.update(10);
        try s.send("b");
        s.current = 11;
        try s.flush();

        s.current = 40;
        try s.flush();
        try std.testing.expectEqual(@as(u32, 8), s.ssthresh);
        s.current = 41;
        try s.flush();
        try std.testing.expectEqual(@as(u64, 2), s.stats.timeout_retransmits);
        try std.testing.expectEqual(@as(u32, 8), s.ssthresh);

        // Reordering can arm a fast retry within the timed-out flight.
        s.config.fast_resend = 2;
        s.send_buffer.items[0].fast_acks = 2;
        s.current = 42;
        try s.flush();
        try std.testing.expectEqual(@as(u64, 1), s.stats.fast_retransmits);
        try std.testing.expectEqual(@as(u32, 1), s.cwnd);
        try std.testing.expectEqual(@as(u32, 8), s.ssthresh);

        try acknowledge(&s, base, 10, 75);
        try acknowledge(&s, base +% 1, 11, 76);
        try std.testing.expectEqual(@as(u32, 1), s.cwnd);
        try std.testing.expectEqual(@as(u32, 8), s.ssthresh);
        try s.send("fresh");
        try s.flush();
        try acknowledge(&s, base +% 2, 76, 98);
        try std.testing.expect(s.smoothed_rtt > 40);
        try std.testing.expectEqual(@as(u32, 2), s.cwnd);
        try std.testing.expectEqual(@as(u32, 8), s.ssthresh);

        try s.send("queued");
        try s.flush();
        try acknowledge(&s, base +% 3, 98, 164);
        try std.testing.expectEqual(@as(u32, 2), s.cwnd);
        try std.testing.expectEqual(@as(u32, 2), s.ssthresh);
    }
}

test "an original-send echo restores the reduced window only after the old flight" {
    for ([_]bool{ true, false }) |original_ack| {
        var s = try session(allocator);
        defer s.deinit();
        const base: u32 = std.math.maxInt(u32) - 1;
        const first_at: u32 = std.math.maxInt(u32) - 15;
        const retry_at = first_at +% 30;
        s.send_next = base;
        s.send_una = base;
        s.cwnd = 8;
        s.increment = @as(u64, s.cwnd) * s.mss();
        s.config.early_retransmit = true;
        s.rx_rto = 30;
        for (0..6) |_| try s.send("data");
        try s.update(first_at);
        for (s.send_buffer.items[1..]) |*segment| segment.resend_at = retry_at + 100;

        s.current = retry_at;
        try s.flush();
        try std.testing.expectEqual(@as(u64, 1), s.stats.timeout_retransmits);
        try std.testing.expectEqual(@as(u32, 1), s.cwnd);
        try std.testing.expectEqual(@as(u32, 4), s.ssthresh);
        try acknowledge(&s, base, if (original_ack) first_at else retry_at, retry_at + 10);
        try std.testing.expectEqual(@as(u32, 1), s.cwnd);
        for (1..6) |i| try acknowledge(&s, base +% @as(u32, @intCast(i)), first_at, retry_at + 10 + @as(u32, @intCast(i)));
        try std.testing.expectEqual(base +% 6, s.send_una);
        try std.testing.expectEqual(@as(u32, if (original_ack) 4 else 1), s.cwnd);
        try std.testing.expectEqual(!original_ack, adaptive.state(&s).timeout.active);
        try std.testing.expectEqual(@as(u64, s.cwnd) * s.mss(), s.increment);
    }
}

test "adaptive congestion stops probing and grows additively on queue delay" {
    var s = try session(allocator);
    defer s.deinit();
    const mss = s.mss();
    s.cwnd = 2;
    s.ssthresh = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.rtt_sampled = true;
    s.minimum_rtt_ms = 20;
    s.smoothed_rtt = 20;
    s.rtt_variance = 0;
    s.current = 100;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 4), s.cwnd);
    try std.testing.expectEqual(@as(u64, 4) * mss, s.increment);
    try std.testing.expect(adaptive.state(&s).probing);

    s.smoothed_rtt = 25;
    s.current = 110;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 5), s.cwnd);
    try std.testing.expectEqual(@as(u64, 5) * mss, s.increment);

    s.cwnd = 8;
    s.increment = @as(u64, s.cwnd) * mss;
    s.smoothed_rtt = 30;
    s.current = 120;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 8), s.cwnd);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u64, 8) * mss, s.increment);

    s.current = 140;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 8), s.cwnd);
    try std.testing.expectEqual(@as(u64, 8) * mss + mss / 8, s.increment);
    for (0..8) |_| adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 9), s.cwnd);

    s.smoothed_rtt = 20;
    s.current = 160;
    const credit = s.increment;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 9), s.cwnd);
    try std.testing.expectEqual(credit + @as(u64, mss) * mss / credit + mss / 16, s.increment);
}

test "a quiet queued flight spaces first timeout retries across wrap" {
    var s = try session(allocator);
    defer s.deinit();
    const initial_at: u32 = std.math.maxInt(u32) - 15;
    const timeout_at = initial_at +% 60;
    s.send_next = std.math.maxInt(u32) - 1;
    s.send_una = s.send_next;
    s.cwnd = 8;
    s.increment = @as(u64, s.cwnd) * s.mss();
    s.config.early_retransmit = true;
    s.config.fast_resend = 2;
    s.rx_rto = 60;
    s.rtt_sampled = true;
    s.minimum_rtt_ms = 20;
    s.smoothed_rtt = 45;
    for (0..4) |_| try s.send("data");
    try s.update(initial_at);
    try s.update(timeout_at);
    try std.testing.expectEqual(@as(u64, 1), s.stats.timeout_retransmits);
    try std.testing.expectEqual(@as(u32, 1), s.cwnd);
    try s.update(timeout_at +% 21);
    try std.testing.expectEqual(@as(u64, 1), s.stats.timeout_retransmits);
    try std.testing.expectEqual(timeout_at +% 22, s.check(timeout_at +% 21));
    try s.update(timeout_at +% 22);
    try std.testing.expectEqual(@as(u64, 2), s.stats.timeout_retransmits);

    // A genuine gap bypasses spacing even while another segment remains held.
    s.send_buffer.items[2].fast_acks = 2;
    try s.update(timeout_at +% 23);
    try std.testing.expectEqual(@as(u64, 3), s.stats.timeout_retransmits);
    try std.testing.expectEqual(@as(u32, 1), s.send_buffer.items[3].transmissions);
    try s.update(timeout_at +% 47);
    try std.testing.expectEqual(@as(u64, 4), s.stats.timeout_retransmits);
}

test "an echo of the retry opens the rest of a spaced flight" {
    for ([_]bool{ true, false }) |echo_retry| {
        var s = try session(allocator);
        defer s.deinit();
        s.cwnd = 8;
        s.increment = @as(u64, s.cwnd) * s.mss();
        s.config.early_retransmit = true;
        s.rx_rto = 60;
        s.rtt_sampled = true;
        s.minimum_rtt_ms = 20;
        s.smoothed_rtt = 45;
        for (0..4) |_| try s.send("data");
        try s.update(10);
        try s.update(70);
        try std.testing.expect(adaptive.timeoutSpacing(&s, 71) != null);
        try acknowledge(&s, 0, if (echo_retry) 70 else 10, 71);
        try std.testing.expectEqual(echo_retry, adaptive.timeoutSpacing(&s, 71) == null);
    }
}

test "adaptive probing accelerates only on queue-free measurable paths" {
    var s = try session(allocator);
    defer s.deinit();
    const mss = s.mss();
    s.ssthresh = 2;
    s.rtt_sampled = true;

    s.cwnd = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.minimum_rtt_ms = 4;
    s.smoothed_rtt = 4;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 3), s.cwnd);
    try std.testing.expectEqual(@as(u64, 3) * mss, s.increment);

    s.cwnd = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.minimum_rtt_ms = 0;
    s.smoothed_rtt = 0;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 3), s.cwnd);

    s.cwnd = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.minimum_rtt_ms = 5;
    s.smoothed_rtt = 6;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 4), s.cwnd);
    try std.testing.expectEqual(@as(u64, 4) * mss, s.increment);
}

test "adaptive RTO cushion applies only with multiple records in flight" {
    var s = try session(allocator);
    defer s.deinit();
    const mss = s.mss();
    s.cwnd = 2;
    s.ssthresh = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.rtt_sampled = true;
    s.minimum_rtt_ms = 20;
    s.smoothed_rtt = 20;
    s.rx_rto = 30;
    const first = try allocator.alloc(u8, 1);
    try s.send_buffer.append(allocator, .{ .data = first });
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 30), s.rx_rto);
    const second = try allocator.alloc(u8, 1);
    try s.send_buffer.append(allocator, .{ .data = second });
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 60), s.rx_rto);
}

test "slow start exits on sustained queue delay without dropping the window" {
    var s = try session(allocator);
    defer s.deinit();
    const mss = s.mss();
    s.cwnd = 10;
    s.ssthresh = 64;
    s.increment = @as(u64, s.cwnd) * mss;
    s.rtt_sampled = true;
    s.minimum_rtt_ms = 20;
    s.smoothed_rtt = 20;
    try std.testing.expect(!adaptive.delayExit(&s, null));
    s.smoothed_rtt = 40;
    try std.testing.expect(!adaptive.delayExit(&s, null));
    s.smoothed_rtt = 41;
    try std.testing.expect(adaptive.delayExit(&s, null));
    adaptive.exitSlowStart(&s, mss);
    try std.testing.expectEqual(@as(u32, 10), s.cwnd);
    try std.testing.expectEqual(@as(u32, 10), s.ssthresh);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u64, 10) * mss, s.increment);
    s.smoothed_rtt = 20;
    try std.testing.expect(!adaptive.delayExit(&s, null));
}

test "adaptive state survives capacity and allocating MTU changes" {
    var s = try session(allocator);
    defer s.deinit();
    const buffer = s.packet_buffer.ptr;
    adaptive.state(&s).probing = false;
    adaptive.state(&s).timeout = .{ .end = 77, .first_sent_at = 19, .probe_distance = 3, .active = true, .original_acked = true };
    try s.setMtuWithinCapacity(80);
    try std.testing.expectEqual(buffer, s.packet_buffer.ptr);
    try std.testing.expectEqual(@as(usize, 100), s.packet_buffer.len);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u32, 77), adaptive.state(&s).timeout.end);
    try std.testing.expect(adaptive.state(&s).timeout.original_acked);
    try s.setMtuWithinCapacity(100);
    try s.setMtu(160);
    try std.testing.expectEqual(@as(usize, 160), s.packet_buffer.len);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u32, 19), adaptive.state(&s).timeout.first_sent_at);
    try std.testing.expectEqual(@as(u16, 3), adaptive.state(&s).timeout.probe_distance);
}
