const std = @import("std");
const kcp = @import("mod.zig");
const a = std.testing.allocator;
const Inbox = struct {
    packets: std.ArrayList([]u8) = .empty,
    fn output(ctx: ?*anyopaque, bytes: []const u8) !void {
        const self: *Inbox = @ptrCast(@alignCast(ctx.?));
        const owned = try a.dupe(u8, bytes);
        errdefer a.free(owned);
        try self.packets.append(a, owned);
    }
    fn deinit(self: *Inbox) void {
        for (self.packets.items) |p| a.free(p);
        self.packets.deinit(a);
    }
    fn deliver(self: *Inbox, session: *kcp.Session, tick: usize, impaired: bool) !void {
        // Deterministic bidirectional loss, reverse order, and duplicates.
        while (self.packets.items.len > 0) {
            const p = self.packets.pop().?;
            defer a.free(p);
            if (impaired and tick % 11 == 3) continue;
            try session.input(p);
            if (impaired and tick % 7 == 2) try session.input(p);
        }
    }
};
const fast: kcp.Config = .{ .mtu = 200, .interval_ms = 10, .nodelay = 1, .fast_resend = 2, .congestion_control = false };
fn create(inbox: *Inbox, config: kcp.Config) !kcp.Session {
    return kcp.Session.init(a, 42, config, .{ .context = inbox, .send = Inbox.output });
}

test "messages survive loss reorder duplicates and sequence/clock wrap" {
    var ab: Inbox = .{};
    defer ab.deinit();
    var ba: Inbox = .{};
    defer ba.deinit();
    var sender = try create(&ab, fast);
    defer sender.deinit();
    var receiver = try create(&ba, fast);
    defer receiver.deinit();
    sender.send_next = 0xfffffff0;
    sender.send_una = sender.send_next;
    receiver.receive_next = sender.send_next;
    var payload: [1000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    for (0..50) |i| try sender.send(payload[0..if (i % 5 == 0) 0 else payload.len - i]);
    var received: usize = 0;
    var out: [1000]u8 = undefined;
    for (0..10000) |tick| {
        const now = @as(u32, 0xfffffe00) +% @as(u32, @intCast(tick * 10));
        try sender.update(now);
        try receiver.update(now);
        try ab.deliver(&receiver, tick, true);
        try ba.deliver(&sender, tick + 1, true);
        while (receiver.peekSize() != null) {
            const n = try receiver.recv(&out);
            const len = if (received % 5 == 0) 0 else payload.len - received;
            try std.testing.expectEqualSlices(u8, payload[0..len], out[0..n]);
            received += 1;
        }
        if (received == 50 and sender.pendingSend() == 0) break;
    }
    try std.testing.expectEqual(@as(usize, 50), received);
    try std.testing.expectEqual(@as(usize, 0), sender.pendingSend());
    try std.testing.expect(sender.stats.timeout_retransmits + sender.stats.fast_retransmits > 0);
}

test "fast retransmit repairs a gap before RTO" {
    var ab: Inbox = .{};
    defer ab.deinit();
    var ba: Inbox = .{};
    defer ba.deinit();
    var sender = try create(&ab, fast);
    defer sender.deinit();
    var receiver = try create(&ba, fast);
    defer receiver.deinit();
    const data = [_]u8{7} ** 176;
    for (0..5) |_| try sender.send(&data);
    try sender.update(0);
    try receiver.update(0);
    a.free(ab.packets.orderedRemove(0));
    for (0..2) |i| {
        const p = ab.packets.orderedRemove(0);
        defer a.free(p);
        try receiver.input(p);
        try receiver.flush();
        try ba.deliver(&sender, i, false);
    }
    try sender.update(10);
    try std.testing.expectEqual(@as(u64, 1), sender.stats.fast_retransmits);
    try std.testing.expectEqual(@as(u64, 0), sender.stats.timeout_retransmits);
}

test "zero window recovers and probes a lost window announcement" {
    var ab: Inbox = .{};
    defer ab.deinit();
    var ba: Inbox = .{};
    defer ba.deinit();
    var cfg = fast;
    cfg.send_window = 256;
    var sender = try create(&ab, cfg);
    defer sender.deinit();
    var receiver = try create(&ba, cfg);
    defer receiver.deinit();
    for (0..160) |_| try sender.send("x");
    for (0..100) |tick| {
        try sender.update(@intCast(tick * 10));
        try receiver.update(@intCast(tick * 10));
        try ab.deliver(&receiver, tick, false);
        try ba.deliver(&sender, tick, false);
    }
    try std.testing.expectEqual(@as(u32, 0), sender.remote_window);
    try std.testing.expectEqual(@as(usize, 128), receiver.receive_queue.items.len);
    var out: [10]u8 = undefined;
    var count: usize = 0;
    while (receiver.peekSize() != null) {
        _ = try receiver.recv(&out);
        count += 1;
    }
    try receiver.flush();
    // Drop WINS: sender must recover with WASK at the 5-second deadline.
    while (ba.packets.pop()) |p| a.free(p);
    for (100..2000) |tick| {
        try sender.update(@intCast(tick * 10));
        try receiver.update(@intCast(tick * 10));
        try ab.deliver(&receiver, tick, false);
        try ba.deliver(&sender, tick, false);
        while (receiver.peekSize() != null) {
            _ = try receiver.recv(&out);
            count += 1;
        }
        if (count == 160 and sender.pendingSend() == 0) break;
    }
    try std.testing.expectEqual(@as(usize, 160), count);
    try std.testing.expectEqual(@as(usize, 0), sender.pendingSend());
}

test "stream coalescing backpressure and too-small receive are atomic" {
    var ab: Inbox = .{};
    defer ab.deinit();
    var ba: Inbox = .{};
    defer ba.deinit();
    var cfg = fast;
    cfg.stream = true;
    cfg.max_send_segments = 1;
    var sender = try create(&ab, cfg);
    defer sender.deinit();
    var receiver = try create(&ba, cfg);
    defer receiver.deinit();
    try sender.send("hello ");
    try sender.send("world");
    try std.testing.expectEqual(@as(usize, 1), sender.pendingSend());
    try std.testing.expectError(error.SendQueueFull, sender.send(&([_]u8{3} ** 180)));
    try sender.update(0);
    try ab.deliver(&receiver, 0, false);
    var short: [3]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, receiver.recv(&short));
    var out: [11]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 11), try receiver.recv(&out));
    try std.testing.expectEqualSlices(u8, "hello world", &out);
    try std.testing.expectError(error.WouldBlock, receiver.recv(&out));
}

test "malformed packet suffix does not mutate state" {
    var inbox: Inbox = .{};
    defer inbox.deinit();
    var s = try create(&inbox, fast);
    defer s.deinit();
    var bytes: [49]u8 = @splat(0);
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128 }).encode(bytes[0..24]);
    (kcp.wire.Header{ .conv = 42, .command = .ack, .window = 128 }).encode(bytes[24..48]);
    try std.testing.expectError(error.TruncatedPacket, s.input(&bytes));
    try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
    try std.testing.expectEqual(@as(u32, 0), s.receive_next);
    bytes[4] = 99;
    try std.testing.expectError(error.InvalidCommand, s.input(bytes[0..24]));
    bytes[4] = 81;
    bytes[0] = 41;
    try std.testing.expectError(error.ConversationMismatch, s.input(bytes[0..24]));
    bytes[0] = 42;
    bytes[20] = 1;
    try std.testing.expectError(error.InvalidLength, s.input(bytes[0..24]));
}

test "bounded ACK queue and dead link detection" {
    var inbox: Inbox = .{};
    defer inbox.deinit();
    var cfg = fast;
    cfg.max_pending_acks = 1;
    cfg.dead_link = 2;
    var s = try create(&inbox, cfg);
    defer s.deinit();
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128 }).encode(&packet);
    try s.input(&packet);
    try std.testing.expectError(error.AckQueueFull, s.input(&packet));
    try s.send("lost");
    try s.update(0);
    try std.testing.expectEqual(@as(u32, 10), s.check(0));
    try s.update(200);
    try std.testing.expect(s.dead);
    try std.testing.expectError(error.DeadLink, s.send("new"));
}

test "congestion-controlled standard mode delivers fragmented messages" {
    var ab: Inbox = .{};
    defer ab.deinit();
    var ba: Inbox = .{};
    defer ba.deinit();
    var sender = try create(&ab, .{});
    defer sender.deinit();
    var receiver = try create(&ba, .{});
    defer receiver.deinit();
    const payload = [_]u8{0xab} ** 4000;
    try sender.send(&payload);
    var out: [4000]u8 = undefined;
    for (0..200) |tick| {
        try sender.update(@intCast(tick * 10));
        try receiver.update(@intCast(tick * 10));
        try ab.deliver(&receiver, tick, false);
        try ba.deliver(&sender, tick, false);
        if (receiver.peekSize() != null) {
            try std.testing.expectEqualSlices(u8, &payload, out[0..try receiver.recv(&out)]);
            return;
        }
    }
    return error.DeliveryTimeout;
}

fn discard(_: ?*anyopaque, _: []const u8) !void {}
fn allocationCase(allocator: std.mem.Allocator) !void {
    var cfg = fast;
    cfg.stream = true;
    var s = try kcp.Session.init(allocator, 42, cfg, .{ .send = discard });
    defer s.deinit();
    try s.send("initial");
    try s.send(&([_]u8{0x42} ** 400));
    var packet: [25]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .length = 1 }).encode(packet[0..24]);
    packet[24] = 1;
    try s.input(&packet);
    var out: [1]u8 = undefined;
    _ = try s.recv(&out);
    try s.update(0);
}
test "all allocation failures release owned segments" {
    try std.testing.checkAllAllocationFailures(a, allocationCase, .{});
}

const FailingOutput = struct {
    fail: bool = true,
    fn emit(ctx: ?*anyopaque, _: []const u8) !void {
        const self: *FailingOutput = @ptrCast(@alignCast(ctx.?));
        if (self.fail) return error.OutputUnavailable;
    }
};
test "output failure retains ACKs and recovers pending sends" {
    var output: FailingOutput = .{};
    var s = try kcp.Session.init(a, 42, fast, .{ .context = &output, .send = FailingOutput.emit });
    defer s.deinit();
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128 }).encode(&packet);
    try s.input(&packet);
    try s.send("retry");
    try std.testing.expectError(error.OutputUnavailable, s.update(0));
    try std.testing.expectEqual(@as(usize, 1), s.acks.items.len);
    try std.testing.expectEqual(@as(usize, 1), s.pendingSend());
    output.fail = false;
    try s.update(200);
    try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
    try std.testing.expectEqual(@as(u64, 1), s.stats.timeout_retransmits);
    try std.testing.expect(s.stats.datagrams_sent > 0);
}
test "configuration and official 127-fragment boundary" {
    try std.testing.expectError(error.InvalidConfig, kcp.Session.init(a, 0, .{ .mtu = 49 }, .{ .send = discard }));
    try std.testing.expectError(error.InvalidConfig, kcp.Session.init(a, 0, .{ .receive_window = 127 }, .{ .send = discard }));
    var s = try kcp.Session.init(a, 0, .{ .mtu = 50 }, .{ .send = discard });
    defer s.deinit();
    try s.send(&([_]u8{1} ** (26 * 127)));
    try std.testing.expectEqual(@as(usize, 127), s.pendingSend());
    try std.testing.expectError(error.MessageTooLarge, s.send(&([_]u8{1} ** (26 * 128))));
    try std.testing.expectEqual(@as(usize, 127), s.pendingSend());
}
