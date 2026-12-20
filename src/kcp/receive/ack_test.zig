//! ACK estimates and retirement must refer to a selected transmission.
const std = @import("std");
const Session = @import("../session.zig").Session;
const wire = @import("../wire.zig");
const allocator = std.testing.allocator;
const payload = "abcdefghijklmnopqrstuvwxyz";
const Output = struct {
    fail: bool = false,
    last: ?wire.Command = null,
    fn send(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.last = (try wire.Header.decode(bytes)).command;
        if (self.fail) return error.Unavailable;
    }
    fn init(self: *@This()) !Session {
        return Session.init(allocator, 42, .{ .mtu = 50, .nodelay = 1, .congestion_control = false, .fast_resend = 2 }, .{ .context = self, .send = send });
    }
};
const Estimate = struct {
    sampled: bool,
    rtt: u32,
    variance: u32,
    rto: u32,
    fn get(s: *const Session) @This() {
        return .{ .sampled = s.rtt_sampled, .rtt = s.smoothed_rtt, .variance = s.rtt_variance, .rto = s.rx_rto };
    }
};
fn ack(sequence: u32, una: u32, timestamp: u32) [wire.overhead]u8 {
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .ack, .window = 128, .sequence = sequence, .unacknowledged = una, .timestamp = timestamp }).encode(&bytes);
    return bytes;
}
test "batched ACK datagram preserves per-ACK RTT and congestion growth" {
    var output: Output = .{};
    var s = try Session.init(allocator, 42, .{ .mtu = 50, .nodelay = 1, .congestion_control = true, .fast_resend = 2, .send_window = 128 }, .{ .context = &output, .send = Output.send });
    defer s.deinit();
    const mss = s.mss();
    for (0..3) |_| try s.send(payload);
    s.cwnd = 3;
    s.ssthresh = 2;
    s.increment = @as(u64, s.cwnd) * mss;
    s.rtt_sampled = true;
    s.minimum_rtt_ms = 20;
    s.smoothed_rtt = 20;
    s.rtt_variance = 0;
    try s.update(10);
    try std.testing.expectEqual(@as(u32, 3), s.send_next);
    var packet: [wire.overhead * 3]u8 = undefined;
    for (0..3) |i| {
        const segment = ack(@intCast(i), @intCast(i + 1), 10);
        @memcpy(packet[i * wire.overhead ..][0..wire.overhead], &segment);
    }
    const events = try s.inputDeferredAtWithProgress(&packet, 30);
    try std.testing.expectEqual(@as(u32, 3), events);
    try std.testing.expectEqual(@as(u32, 3), s.send_una);
    try std.testing.expectEqual(@as(u32, 20), s.smoothed_rtt);
    try std.testing.expectEqual(@as(u32, 9), s.cwnd);
    try std.testing.expectEqual(@as(u64, 9) * mss, s.increment);

    var single_output: Output = .{};
    var single = try Session.init(allocator, 42, .{ .mtu = 50, .nodelay = 1, .congestion_control = true, .fast_resend = 2, .send_window = 128 }, .{ .context = &single_output, .send = Output.send });
    defer single.deinit();
    for (0..3) |_| try single.send(payload);
    single.cwnd = 3;
    single.ssthresh = 2;
    single.increment = @as(u64, single.cwnd) * mss;
    single.rtt_sampled = true;
    single.minimum_rtt_ms = 20;
    single.smoothed_rtt = 20;
    single.rtt_variance = 0;
    try single.update(10);
    const cumulative = ack(0, 3, 10);
    try std.testing.expectEqual(@as(u32, 1), try single.inputDeferredAtWithProgress(&cumulative, 30));
    try std.testing.expectEqual(@as(u32, 3), single.send_una);
    try std.testing.expectEqual(@as(u32, 5), single.cwnd);
}
test "future ACK without any sent data cannot create an RTT sample" {
    var output: Output = .{};
    var s = try output.init();
    defer s.deinit();
    const before = Estimate.get(&s);
    try s.inputAt(&ack(1, 0, 1), 10);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(usize, 0), s.pendingSend());
}
test "retired ACK does not change the established RTT estimate" {
    var output: Output = .{};
    var s = try output.init();
    defer s.deinit();
    try s.send(payload);
    try s.update(10);
    try s.inputAt(&ack(0, 1, 10), 30);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(0, 0, 10), 80);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(usize, 0), s.pendingSend());
}
test "duplicate selective ACK above a pending hole cannot resample RTT" {
    var output: Output = .{};
    var s = try output.init();
    defer s.deinit();
    for (0..3) |_| try s.send(payload);
    try s.update(10);
    try s.inputAt(&ack(1, 0, 10), 30);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(1, 0, 10), 80);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(u32, 0), s.send_una);
    try std.testing.expectEqual(@as(usize, 2), s.pendingSend());
}
test "valid ACK samples before cumulative UNA retires its matching segment" {
    var output: Output = .{};
    var s = try output.init();
    defer s.deinit();
    for (0..3) |_| try s.send(payload);
    try s.update(10);
    try s.inputAt(&ack(1, 2, 10), 30);
    try std.testing.expect(s.rtt_sampled);
    try std.testing.expectEqual(@as(u32, 20), s.smoothed_rtt);
    try std.testing.expectEqual(@as(u32, 2), s.send_una);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(1, 3, 10), 80);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(usize, 0), s.pendingSend());
}
test "combined cumulative and selective ACK retirement preserves holes across sequence wrap" {
    for ([_]u32{ 0xffffffff, 0 }) |selected| {
        var output: Output = .{};
        var s = try output.init();
        defer s.deinit();
        s.send_next = 0xfffffffd;
        s.send_una = s.send_next;
        for (0..5) |_| try s.send(payload);
        try s.update(10);
        try s.inputAt(&ack(selected, 0xffffffff, 10), 30);
        try std.testing.expectEqual(@as(usize, 2), s.pendingSend());
        const first = if (selected == 0) @as(u32, 0xffffffff) else 0;
        try std.testing.expectEqual(first, s.send_una);
        try std.testing.expectEqual(first, s.send_buffer.items[0].sequence);
        try std.testing.expectEqual(@as(u32, 1), s.send_buffer.items[1].sequence);
        try std.testing.expectEqual(@as(u32, 20), s.smoothed_rtt);
    }
}
test "ACK membership and RTT remain valid across sequence and clock wrap" {
    var output: Output = .{};
    var s = try output.init();
    defer s.deinit();
    s.send_next = 0xfffffffe;
    s.send_una = s.send_next;
    for (0..3) |_| try s.send(payload);
    try s.update(0xfffffffe);
    const cold = Estimate.get(&s);
    try s.inputAt(&ack(1, 0xfffffffe, 0xfffffffe), 0);
    try std.testing.expectEqualDeep(cold, Estimate.get(&s));
    try s.inputAt(&ack(0xffffffff, 0, 0xfffffffe), 1);
    try std.testing.expectEqual(@as(u32, 3), s.smoothed_rtt);
    try std.testing.expectEqual(@as(u32, 0), s.send_una);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(0xffffffff, 0, 0xfffffffe), 2);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try s.inputAt(&ack(0, 1, 0xfffffffe), 3);
    try std.testing.expectEqual(@as(usize, 0), s.pendingSend());
}
test "failure flushing ACKs does not mark a following unpacked PUSH transmitted" {
    var output: Output = .{ .fail = true };
    var s = try output.init();
    defer s.deinit();
    try s.send(payload);
    try s.acks.append(allocator, .{ .sequence = 42, .timestamp = 10 });
    try std.testing.expectError(error.Unavailable, s.update(10));
    try std.testing.expectEqual(wire.Command.ack, output.last.?);
    try std.testing.expectEqual(@as(u32, 0), s.send_buffer.items[0].transmissions);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(0, 0, 10), 30);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(usize, 1), s.pendingSend());
    try std.testing.expectError(error.InvalidAcknowledgment, s.inputAt(&ack(0, 1, 10), 30));
}
test "failed packed prefix preserves untransmitted suffix and ignores its ACK" {
    var output: Output = .{ .fail = true };
    var s = try output.init();
    defer s.deinit();
    for (0..3) |_| try s.send(payload);
    try std.testing.expectError(error.Unavailable, s.update(10));
    try std.testing.expectEqual(@as(u32, 1), s.send_buffer.items[0].transmissions);
    try std.testing.expectEqual(@as(u32, 0), s.send_buffer.items[1].transmissions);
    const before = Estimate.get(&s);
    try s.inputAt(&ack(1, 0, 10), 30);
    try std.testing.expectEqualDeep(before, Estimate.get(&s));
    try std.testing.expectEqual(@as(usize, 3), s.pendingSend());
    try std.testing.expectError(error.InvalidAcknowledgment, s.inputAt(&ack(1, 2, 10), 30));
    output.fail = false;
    s.current = 50;
    try s.flush();
    try s.inputAt(&ack(2, 3, 50), 70);
    try std.testing.expectEqual(@as(usize, 0), s.pendingSend());
}
test "failure before packing a resend preserves timeout and fast retry state" {
    for ([_]bool{ false, true }) |fast| {
        var output: Output = .{};
        var s = try output.init();
        defer s.deinit();
        try s.send(payload);
        try s.update(10);
        if (fast) s.send_buffer.items[0].fast_acks = 2;
        const before = s.send_buffer.items[0];
        try s.acks.append(allocator, .{ .sequence = 42, .timestamp = 10 });
        output.fail = true;
        s.current = if (fast) 20 else 300;
        try std.testing.expectError(error.Unavailable, s.flush());
        try std.testing.expectEqualDeep(before, s.send_buffer.items[0]);
        try std.testing.expectEqual(@as(u64, 0), s.stats.timeout_retransmits);
        try std.testing.expectEqual(@as(u64, 0), s.stats.fast_retransmits);
    }
}
test "duplicate ACK in one datagram does not bias its valid RTT observations" {
    var left_output: Output = .{};
    var right_output: Output = .{};
    var left = try left_output.init();
    defer left.deinit();
    var right = try right_output.init();
    defer right.deinit();
    for (0..3) |_| {
        try left.send(payload);
        try right.send(payload);
    }
    try left.update(10);
    try right.update(10);
    var valid: [wire.overhead * 2]u8 = undefined;
    @memcpy(valid[0..wire.overhead], &ack(0, 0, 10));
    @memcpy(valid[wire.overhead..], &ack(1, 0, 10));
    var duplicate: [wire.overhead * 3]u8 = undefined;
    @memcpy(duplicate[0..wire.overhead], &ack(0, 0, 10));
    @memcpy(duplicate[wire.overhead..][0..wire.overhead], &ack(0, 0, 10));
    @memcpy(duplicate[wire.overhead * 2 ..], &ack(1, 0, 10));
    try left.inputAt(&valid, 30);
    try right.inputAt(&duplicate, 30);
    try std.testing.expectEqualDeep(Estimate.get(&left), Estimate.get(&right));
    try std.testing.expectEqual(left.pendingSend(), right.pendingSend());
}
test "invalid future ACK cannot mask a valid fast ACK in the same datagram" {
    var left_output: Output = .{};
    var right_output: Output = .{};
    var left = try left_output.init();
    defer left.deinit();
    var right = try right_output.init();
    defer right.deinit();
    for (0..3) |_| {
        try left.send(payload);
        try right.send(payload);
    }
    try left.update(10);
    try right.update(10);
    var mixed: [wire.overhead * 2]u8 = undefined;
    @memcpy(mixed[0..wire.overhead], &ack(10, 0, 11));
    @memcpy(mixed[wire.overhead..], &ack(2, 0, 10));
    try left.inputAt(&ack(2, 0, 10), 30);
    try right.inputAt(&mixed, 30);
    try std.testing.expectEqualDeep(Estimate.get(&left), Estimate.get(&right));
    try std.testing.expectEqual(left.pendingSend(), right.pendingSend());
    for (left.send_buffer.items, right.send_buffer.items) |a, b|
        try std.testing.expectEqual(a.fast_acks, b.fast_acks);
}
