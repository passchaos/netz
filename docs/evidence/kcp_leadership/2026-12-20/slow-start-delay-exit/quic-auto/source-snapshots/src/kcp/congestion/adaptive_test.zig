//! Delay-aware congestion probing, RTO cushion and packet-buffer state retention.
const std = @import("std");
const Session = @import("../session.zig").Session;
const adaptive = @import("adaptive.zig");
const allocator = std.testing.allocator;

fn discard(_: ?*anyopaque, _: []const u8) !void {}

fn session(a: std.mem.Allocator) !Session {
    return Session.init(a, 42, .{ .mtu = 100, .send_window = 128, .interval_ms = 10, .nodelay = 1 }, .{ .send = discard });
}

test "adaptive congestion probes at low delay and holds on queue delay" {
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
    try std.testing.expectEqual(@as(u32, 7), s.cwnd);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u64, 7) * mss, s.increment);

    s.current = 140;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 7), s.cwnd);
    try std.testing.expectEqual(@as(u64, 7) * mss, s.increment);

    s.smoothed_rtt = 20;
    s.current = 160;
    adaptive.ack(&s, mss);
    try std.testing.expectEqual(@as(u32, 7), s.cwnd);
    try std.testing.expect(s.increment > @as(u64, 7) * mss);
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
    try std.testing.expect(!adaptive.delayExit(&s));
    s.smoothed_rtt = 40;
    try std.testing.expect(!adaptive.delayExit(&s));
    s.smoothed_rtt = 41;
    try std.testing.expect(adaptive.delayExit(&s));
    adaptive.exitSlowStart(&s, mss);
    try std.testing.expectEqual(@as(u32, 10), s.cwnd);
    try std.testing.expectEqual(@as(u32, 10), s.ssthresh);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u64, 10) * mss, s.increment);
    s.smoothed_rtt = 20;
    try std.testing.expect(!adaptive.delayExit(&s));
}

test "adaptive state survives capacity and allocating MTU changes" {
    var s = try session(allocator);
    defer s.deinit();
    const buffer = s.packet_buffer.ptr;
    adaptive.state(&s).probing = false;
    adaptive.state(&s).last_reduce_ms = 77;
    try s.setMtuWithinCapacity(80);
    try std.testing.expectEqual(buffer, s.packet_buffer.ptr);
    try std.testing.expectEqual(@as(usize, 100), s.packet_buffer.len);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u32, 77), adaptive.state(&s).last_reduce_ms);
    try s.setMtuWithinCapacity(100);
    try s.setMtu(160);
    try std.testing.expectEqual(@as(usize, 160), s.packet_buffer.len);
    try std.testing.expect(!adaptive.state(&s).probing);
    try std.testing.expectEqual(@as(u32, 77), adaptive.state(&s).last_reduce_ms);
}
