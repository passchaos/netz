const std = @import("std");
const kcp = @import("mod.zig");
const a = std.testing.allocator;
fn discard(_: ?*anyopaque, _: []const u8) !void {}
fn session(allocator: std.mem.Allocator) !kcp.Session {
    return kcp.Session.init(allocator, 42, .{}, .{ .send = discard });
}

test "MTU changes preserve fragments and reject unsafe shrink" {
    var s = try session(a);
    defer s.deinit();
    try s.send(&([_]u8{1} ** 1500));
    const original = s.send_queue.items[0].data;
    try std.testing.expectError(error.MtuBusy, s.setMtu(200));
    try std.testing.expectEqual(@as(u32, 1400), s.config.mtu);
    try s.setMtu(1600);
    try std.testing.expectEqual(@as(u32, 1576), s.mss());
    try std.testing.expectEqual(original.ptr, s.send_queue.items[0].data.ptr);
    try std.testing.expectEqual(@as(u8, 1), s.send_queue.items[0].fragment);
    try std.testing.expectError(error.InvalidConfig, s.setMtu(49));
}
test "failed MTU allocation leaves packet buffer and queued message unchanged" {
    var failing = std.testing.FailingAllocator.init(a, .{});
    var s = try session(failing.allocator());
    defer s.deinit();
    try s.send("keep");
    const original = s.packet_buffer.ptr;
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, s.setMtu(1600));
    try std.testing.expectEqual(@as(u32, 1400), s.config.mtu);
    try std.testing.expectEqual(original, s.packet_buffer.ptr);
    try std.testing.expectEqualStrings("keep", s.send_queue.items[0].data);
}
test "MTU within reserved capacity changes the limit without allocation" {
    var failing = std.testing.FailingAllocator.init(a, .{});
    var s = try session(failing.allocator());
    defer s.deinit();
    const buffer = s.packet_buffer.ptr;
    const allocations = failing.alloc_index;
    failing.fail_index = allocations;
    s.cwnd = 3;
    try s.setMtuWithinCapacity(1200);
    try std.testing.expectEqual(@as(u32, 1200), s.config.mtu);
    try std.testing.expectEqual(@as(u64, 3 * 1176), s.increment);
    try s.setMtuWithinCapacity(1400);
    try std.testing.expectEqual(buffer, s.packet_buffer.ptr);
    try std.testing.expectEqual(@as(usize, 1400), s.packet_buffer.len);
    try std.testing.expectEqual(allocations, failing.alloc_index);
    try std.testing.expectError(error.MtuCapacityExceeded, s.setMtuWithinCapacity(1500));
    try std.testing.expectError(error.InvalidConfig, s.setMtuWithinCapacity(49));
    try std.testing.expectEqual(@as(u32, 1400), s.config.mtu);
    try std.testing.expectEqual(buffer, s.packet_buffer.ptr);
}
test "capacity MTU changes preserve queued and in-flight fragment boundaries" {
    var s = try session(a);
    defer s.deinit();
    try s.send(&([_]u8{1} ** 1000));
    const data = s.send_queue.items[0].data.ptr;
    try s.setMtuWithinCapacity(1200);
    try std.testing.expectEqual(data, s.send_queue.items[0].data.ptr);
    try std.testing.expectError(error.MtuBusy, s.setMtuWithinCapacity(900));
    try s.update(0);
    try s.flush();
    const sequence = s.send_buffer.items[0].sequence;
    const timestamp = s.send_buffer.items[0].timestamp;
    try std.testing.expectError(error.MtuBusy, s.setMtuWithinCapacity(900));
    try s.setMtuWithinCapacity(1400);
    try std.testing.expectEqual(data, s.send_buffer.items[0].data.ptr);
    try std.testing.expectEqual(sequence, s.send_buffer.items[0].sequence);
    try std.testing.expectEqual(timestamp, s.send_buffer.items[0].timestamp);
}
test "window and timing changes preserve in-flight segments" {
    var s = try session(a);
    defer s.deinit();
    try s.send("in flight");
    try s.update(0);
    try s.flush();
    const sn = s.send_buffer.items[0].sequence;
    try s.setWindows(64, 256);
    try s.setTiming(1, 10, 2, false);
    try std.testing.expectEqual(sn, s.send_buffer.items[0].sequence);
    try std.testing.expectEqual(@as(u32, 0), s.check(0));
    try std.testing.expectEqual(@as(u2, 2), s.probe);
    try std.testing.expectError(error.InvalidConfig, s.setWindows(0, 128));
    try std.testing.expectError(error.InvalidConfig, s.setTiming(1, 9, 2, false));
}
test "minimum RTO and ACK reconfiguration respect observed state and first arrival" {
    var s = try session(a);
    defer s.deinit();
    try s.setMinimumRto(1000);
    try std.testing.expectEqual(@as(u32, 1000), s.rx_rto);
    try std.testing.expectError(error.InvalidConfig, s.setMinimumRto(0));
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128 }).encode(&packet);
    try s.update(100);
    try s.inputAt(&packet, 100);
    s.current = 102;
    try s.setAckPolicy(16, 1, false);
    try std.testing.expectEqual(@as(?u32, 101), s.ack_due_at);
    try std.testing.expectEqual(@as(u32, 102), s.check(102));
    try s.update(102);
    try std.testing.expectEqual(@as(usize, 0), s.acks.items.len);
}
test "stream mode switches require quiescent application data" {
    var s = try session(a);
    defer s.deinit();
    try s.setStreamMode(true);
    try s.send("stream");
    try std.testing.expectError(error.StreamModeBusy, s.setStreamMode(false));
    try s.setStreamMode(true);
}

test "zero millisecond RTT remains a valid adaptive timeout sample" {
    var s = try session(a);
    defer s.deinit();
    try s.setTiming(1, 10, 2, false);
    try s.setMinimumRto(1);
    try std.testing.expectEqual(@as(u32, 200), s.rx_rto);
    try s.send("rtt");
    try s.update(10);
    try std.testing.expectEqual(@as(usize, 1), s.send_buffer.items.len);
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .ack, .window = 128, .timestamp = 10 }).encode(&packet);
    try s.inputAt(&packet, 10);
    try std.testing.expectEqual(@as(u32, 10), s.rx_rto);
    try s.setMinimumRto(100);
    try std.testing.expectEqual(@as(u32, 100), s.rx_rto);
}

test "impossible cumulative ACK cannot discard in-flight application data" {
    var s = try session(a);
    defer s.deinit();
    try s.send("keep");
    try s.update(0);
    try s.flush();
    try std.testing.expectEqual(@as(u32, 1), s.send_next);
    var packet: [24]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .ack, .window = 0, .unacknowledged = 2 }).encode(&packet);
    try std.testing.expectError(error.InvalidAcknowledgment, s.input(&packet));
    try std.testing.expectEqual(@as(usize, 1), s.send_buffer.items.len);
    try std.testing.expectEqualStrings("keep", s.send_buffer.items[0].data);
    try std.testing.expectEqual(@as(u32, 128), s.remote_window);
}

test "large receive windows keep tiny reads within allocator budget" {
    var memory: [16384]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&memory);
    var s = try session(fixed.allocator());
    defer s.deinit();
    try s.setWindows(64, 65535);
    var packet: [28]u8 = undefined;
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .length = 4 }).encode(packet[0..24]);
    @memcpy(packet[24..28], "tiny");
    try s.inputAt(&packet, 0);
    var output: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), try s.recv(&output));
    try std.testing.expectEqualStrings("tiny", &output);
}

test "receive window growth allocation failure preserves queued and buffered data" {
    var failing = std.testing.FailingAllocator.init(a, .{});
    var s = try kcp.Session.init(failing.allocator(), 42, .{ .congestion_control = false, .receive_window = 128 }, .{ .send = discard });
    var cleaned = false;
    defer if (!cleaned) s.deinit();
    var packet: [kcp.wire.overhead + 1]u8 = undefined;
    packet[kcp.wire.overhead] = 'x';
    for (0..128) |sequence| {
        (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = @intCast(sequence), .length = 1 }).encode(packet[0..kcp.wire.overhead]);
        try s.inputAt(&packet, 100);
    }
    for (128..256) |sequence| {
        (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = @intCast(sequence), .length = 1 }).encode(packet[0..kcp.wire.overhead]);
        try s.inputAt(&packet, 100);
    }
    try std.testing.expectEqual(@as(u32, 128), s.receive_next);
    try std.testing.expectEqual(@as(usize, 128), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 128), s.receive_buffer.items.len);
    try s.setWindows(32, 256);
    failing.fail_index = failing.alloc_index;
    var out: [1]u8 = .{0xaa};
    try std.testing.expectError(error.OutOfMemory, s.recv(&out));
    try std.testing.expectEqual(@as(u8, 0xaa), out[0]);
    try std.testing.expectEqual(@as(u32, 128), s.receive_next);
    try std.testing.expectEqual(@as(usize, 128), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 128), s.receive_buffer.items.len);
    try std.testing.expectEqual(@as(u8, 'x'), s.receive_queue.items[0].data[0]);
    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try std.testing.expectEqual(@as(u8, 'x'), out[0]);
    try std.testing.expectEqual(@as(u32, 256), s.receive_next);
    try std.testing.expectEqual(@as(usize, 255), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 0), s.receive_buffer.items.len);
    var rest: [1]u8 = undefined;
    for (0..255) |_| try std.testing.expectEqual(@as(usize, 1), try s.recv(&rest));
    s.deinit();
    cleaned = true;
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
}

test "stream mode switching requires empty receive queues and buffers" {
    var s = try session(a);
    defer s.deinit();
    try s.setStreamMode(true);
    var packet: [kcp.wire.overhead + 1]u8 = undefined;
    packet[kcp.wire.overhead] = 'z';
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = 1, .length = 1 }).encode(packet[0..kcp.wire.overhead]);
    try s.inputAt(&packet, 100);
    try std.testing.expectEqual(@as(usize, 1), s.receive_buffer.items.len);
    try std.testing.expectError(error.StreamModeBusy, s.setStreamMode(false));
    (kcp.wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = 0, .length = 1 }).encode(packet[0..kcp.wire.overhead]);
    try s.inputAt(&packet, 100);
    try std.testing.expectEqual(@as(usize, 2), s.receive_queue.items.len);
    try std.testing.expectEqual(@as(usize, 0), s.receive_buffer.items.len);
    try std.testing.expectError(error.StreamModeBusy, s.setStreamMode(false));
    var out: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try std.testing.expectEqual(@as(u8, 'z'), out[0]);
    try std.testing.expectError(error.StreamModeBusy, s.setStreamMode(false));
    try std.testing.expectEqual(@as(usize, 1), try s.recv(&out));
    try s.setStreamMode(false);
}
