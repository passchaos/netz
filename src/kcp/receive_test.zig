//! Parser, allocation-failure and bounded receive-buffer boundaries.
const std = @import("std");
const Session = @import("session.zig").Session;
const wire = @import("wire.zig");
const a = std.testing.allocator;

fn discard(_: ?*anyopaque, _: []const u8) !void {}

fn encodePush(packet: []u8, sequence: u32, data: []const u8) void {
    (wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = sequence, .timestamp = 10, .length = @intCast(data.len) }).encode(packet[0..wire.overhead]);
    @memcpy(packet[wire.overhead..][0..data.len], data);
}

fn singlePushAllocation(allocator: std.mem.Allocator) !void {
    var s = try Session.init(allocator, 42, .{ .congestion_control = false }, .{ .send = discard });
    defer s.deinit();
    var packet: [wire.overhead + 4]u8 = undefined;
    encodePush(&packet, 0, "data");
    s.inputAt(&packet, 100) catch |err| {
        try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(@as(u32, 0), s.receive_next);
        try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
        try std.testing.expectEqual(@as(usize, 0), s.receive_queue.items.len);
        return err;
    };
    try std.testing.expectEqual(@as(u32, 1), s.receive_next);
    try std.testing.expectEqual(@as(usize, 1), s.acks.items.len);
    try std.testing.expectEqual(@as(usize, 1), s.receive_queue.items.len);
    var out: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), try s.recv(&out));
    try std.testing.expectEqualStrings("data", &out);
}

test "receive allocation failures never acknowledge unpromoted data" {
    try std.testing.checkAllAllocationFailures(a, singlePushAllocation, .{});
}

test "transient receive allocation failures recover on retry without false ACK" {
    var index: usize = 0;
    while (true) : (index += 1) {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = index });
        var s = Session.init(failing.allocator(), 42, .{ .congestion_control = false }, .{ .send = discard }) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        var packet: [wire.overhead + 4]u8 = undefined;
        encodePush(&packet, 0, "data");
        var failed = false;
        s.inputAt(&packet, 100) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(u32, 0), s.receive_next);
            try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
            failed = true;
        };
        if (failed) {
            failing.fail_index = std.math.maxInt(usize);
            try s.inputAt(&packet, 100);
        }
        try std.testing.expectEqual(@as(u32, 1), s.receive_next);
        try std.testing.expectEqual(@as(usize, 1), s.acks.items.len);
        var out: [4]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 4), try s.recv(&out));
        try std.testing.expectEqualStrings("data", &out);
        s.deinit();
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failed) return;
    }
}

fn expectUnchanged(s: *const Session) !void {
    try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
    try std.testing.expectEqual(@as(u32, 0), s.receive_next);
    try std.testing.expectEqual(@as(usize, 0), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(usize, 0), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(u32, 128), s.remote_window);
    try std.testing.expectEqual(@as(usize, 1), s.send_buffer.items.len);
    try std.testing.expectEqual(@as(u32, 0), s.send_una);
    try std.testing.expectEqual(@as(u32, 1), s.send_next);
    try std.testing.expectEqual(@as(u32, 0), s.send_buffer.items[0].sequence);
    try std.testing.expectEqual(@as(u32, 1), s.send_buffer.items[0].transmissions);
    try std.testing.expectEqualStrings("keep", s.send_buffer.items[0].data);
    try std.testing.expect(!s.rtt_sampled);
}

test "malformed multi-segment packets leave all session state unchanged" {
    var s = try Session.init(a, 42, .{ .congestion_control = false }, .{ .send = discard });
    defer s.deinit();
    try s.send("keep");
    try s.update(0);

    const Case = struct { bytes: [wire.overhead * 2 + 8]u8 = @splat(0), len: usize, expected: anyerror };
    var cases: [8]Case = undefined;
    for (&cases) |*case| {
        (wire.Header{ .conv = 42, .command = .push, .window = 64, .sequence = 0, .length = 1 }).encode(case.bytes[0..wire.overhead]);
        case.bytes[wire.overhead] = 'x';
    }
    // Truncated second header after a complete valid segment.
    cases[0].len = wire.overhead + 1 + 10;
    cases[0].expected = error.TruncatedPacket;
    // Unknown command.
    (wire.Header{ .conv = 42, .command = .push, .window = 64 }).encode(cases[1].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[1].bytes[wire.overhead + 1 + 4] = 99;
    cases[1].len = wire.overhead * 2 + 1;
    cases[1].expected = error.InvalidCommand;
    // Wrong conversation.
    (wire.Header{ .conv = 41, .command = .push, .window = 64 }).encode(cases[2].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[2].len = wire.overhead * 2 + 1;
    cases[2].expected = error.ConversationMismatch;
    // Declared payload exceeds remaining packet bytes.
    (wire.Header{ .conv = 42, .command = .push, .window = 64, .length = 2 }).encode(cases[3].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[3].bytes[wire.overhead * 2 + 1] = 'y';
    cases[3].len = wire.overhead * 2 + 2;
    cases[3].expected = error.InvalidLength;
    // Non-PUSH fragments are invalid.
    (wire.Header{ .conv = 42, .command = .ack, .window = 64, .fragment = 1 }).encode(cases[4].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[4].len = wire.overhead * 2 + 1;
    cases[4].expected = error.InvalidLength;
    // Non-PUSH payloads are invalid.
    (wire.Header{ .conv = 42, .command = .window_tell, .window = 64, .length = 1 }).encode(cases[5].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[5].bytes[wire.overhead * 2 + 1] = 'z';
    cases[5].len = wire.overhead * 2 + 2;
    cases[5].expected = error.InvalidLength;
    // PUSH fragments must stay below the 128-segment official bound.
    (wire.Header{ .conv = 42, .command = .push, .window = 64, .fragment = 128 }).encode(cases[6].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[6].len = wire.overhead * 2 + 1;
    cases[6].expected = error.InvalidLength;
    // Acknowledgment beyond the transmitted prefix.
    (wire.Header{ .conv = 42, .command = .ack, .window = 64, .unacknowledged = 2 }).encode(cases[7].bytes[wire.overhead + 1 ..][0..wire.overhead]);
    cases[7].len = wire.overhead * 2 + 1;
    cases[7].expected = error.InvalidAcknowledgment;

    for (cases) |case| {
        try std.testing.expectError(case.expected, s.inputAt(case.bytes[0..case.len], 100));
        try expectUnchanged(&s);
    }
}

test "malformed suffix prevents earlier acknowledgment from retiring sent data" {
    var s = try Session.init(a, 42, .{ .congestion_control = false }, .{ .send = discard });
    defer s.deinit();
    try s.send("keep");
    try s.update(0);
    var packet: [wire.overhead * 2 + 2]u8 = @splat(0);
    (wire.Header{ .conv = 42, .command = .ack, .window = 64, .sequence = 0, .unacknowledged = 1 }).encode(packet[0..wire.overhead]);
    (wire.Header{ .conv = 42, .command = .push, .window = 64, .length = 1 }).encode(packet[wire.overhead..][0..wire.overhead]);
    try std.testing.expectError(error.InvalidLength, s.inputAt(packet[0 .. wire.overhead * 2], 100));
    try expectUnchanged(&s);
}

test "receive window bounds queued and buffered segments across sequence wrap" {
    var s = try Session.init(a, 42, .{ .congestion_control = false, .receive_window = 128 }, .{ .send = discard });
    defer s.deinit();
    s.receive_next = 0xfffffff0;
    var packet: [wire.overhead + 1]u8 = undefined;
    packet[wire.overhead] = 'x';
    for (0..128) |i| {
        encodePush(&packet, 0xfffffff0 +% @as(u32, @intCast(i)), "x");
        try s.inputAt(&packet, 100);
    }
    try std.testing.expectEqual(@as(u32, 0x70), s.receive_next);
    try std.testing.expectEqual(@as(usize, 128), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 0), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(usize, 128), s.acks.items.len);

    encodePush(&packet, s.receive_next, "a");
    try s.inputAt(&packet, 100);
    try std.testing.expectEqual(@as(usize, 1), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(u32, 0x70), s.receive_next);
    try std.testing.expectEqual(@as(usize, 129), s.acks.items.len);

    encodePush(&packet, s.receive_next +% 127, "b");
    try s.inputAt(&packet, 100);
    try std.testing.expectEqual(@as(usize, 2), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(usize, 130), s.acks.items.len);

    encodePush(&packet, s.receive_next +% 128, "c");
    try s.inputAt(&packet, 100);
    try std.testing.expectEqual(@as(usize, 2), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(usize, 130), s.acks.items.len);

    var out: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try std.testing.expectEqual(@as(u32, 0x71), s.receive_next);
    try std.testing.expectEqual(@as(usize, 128), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 1), s.receive_buffer.items.len);
    try std.testing.expect(s.receive_queue.items.len + s.receive_buffer.items.len <= 2 * 128);
    for (0..127) |_| try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try std.testing.expectEqual(@as(u8, 'a'), out[0]);
    try std.testing.expectEqual(@as(usize, 1), s.receive_buffer.items.len);
}
