const std = @import("std");
const Encoder = @import("../encoder.zig").Encoder;
const Decoder = @import("../decoder.zig").Decoder;
const packet = @import("../packet.zig");
const wire = @import("../../wire.zig");
const Capture = struct {
    packets: std.ArrayList([]u8) = .empty,
    attempts: usize = 0,
    fail_at: ?usize = null,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        self.attempts += 1;
        if (self.fail_at == self.attempts) return error.SystemResources;
        const copy = try std.testing.allocator.dupe(u8, bytes);
        errdefer std.testing.allocator.free(copy);
        try self.packets.append(std.testing.allocator, copy);
    }
    fn deinit(self: *Capture) void {
        for (self.packets.items) |bytes| std.testing.allocator.free(bytes);
        self.packets.deinit(std.testing.allocator);
    }
    fn initEncoder(self: *Capture, parity: u8) !Encoder {
        return Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = parity, .max_payload = 64 }, .{ .context = self, .send = emit });
    }
};
fn record(out: []u8, sequence: u32, command: wire.Command) []const u8 {
    (wire.Header{ .conv = 42, .command = command, .sequence = sequence, .window = 256 }).encode(out[0..wire.overhead]);
    return out[0..wire.overhead];
}
const Delivery = struct {
    count: usize = 0,
    recovered: bool = false,
    sequence: u32 = 0,
    fn accept(context: ?*anyopaque, bytes: []const u8, recovered: bool) !void {
        const self: *Delivery = @ptrCast(@alignCast(context.?));
        self.count += 1;
        self.recovered = recovered;
        self.sequence = (try wire.Header.decode(bytes)).sequence;
    }
};
test "first parity releases storage and ACK proof retires only its deferred tail" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try encoder.updateSpaced(5, 20);
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
    try std.testing.expectEqual(@as(u32, 25), encoder.check(5).?);
    try encoder.updateSpaced(24, 20);
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
    var decoder = try Decoder.init(std.testing.allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivery: Delivery = .{};
    for (capture.packets.items, 0..) |p, i| _ = try decoder.push(p, @intCast(i), .{ .context = &delivery, .receive = Delivery.accept });
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    try std.testing.expectEqual(@as(usize, 1), delivery.count);
    encoder.acknowledge(9);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
    try std.testing.expect(encoder.check(25) == null);
    try encoder.updateSpaced(25, 20);
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
}
test "deferred parity alone recovers when data and prompt parity are erased" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try encoder.updateSpaced(5, 20);
    try encoder.updateSpaced(25, 20);
    try std.testing.expectEqual(@as(usize, 3), capture.packets.items.len);
    var decoder = try Decoder.init(std.testing.allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivery: Delivery = .{};
    _ = try decoder.push(capture.packets.items[2], 25, .{ .context = &delivery, .receive = Delivery.accept });
    try std.testing.expectEqual(@as(usize, 1), delivery.count);
    try std.testing.expect(delivery.recovered);
    try std.testing.expectEqual(@as(u32, 8), delivery.sequence);
}
test "prompt parity wave recovers every actual data shard of a partial group" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(3);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try encoder.push(record(&bytes, 9, .push), 1);
    try encoder.updateSpaced(5, 20);
    try std.testing.expectEqual(@as(usize, 4), capture.packets.items.len);
    var decoder = try Decoder.init(std.testing.allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivery: Delivery = .{};
    for (capture.packets.items[2..]) |p| _ = try decoder.push(p, 5, .{ .context = &delivery, .receive = Delivery.accept });
    try std.testing.expectEqual(@as(usize, 2), delivery.count);
    try std.testing.expect(delivery.recovered);
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    encoder.acknowledge(10);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
    try encoder.updateSpaced(25, 20);
    try std.testing.expectEqual(@as(usize, 4), capture.packets.items.len);
}
test "new PUSH finishes an unacknowledged tail without waiting for its deadline" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try encoder.updateSpaced(5, 20);
    try encoder.push(record(&bytes, 9, .push), 6);
    try std.testing.expectEqual(@as(usize, 4), capture.packets.items.len);
    const old = try packet.Header.decode(capture.packets.items[2]);
    const new = try packet.Header.decode(capture.packets.items[3]);
    try std.testing.expectEqual(@as(u32, 0), old.group);
    try std.testing.expectEqual(@as(u8, 4), old.index);
    try std.testing.expectEqual(@as(u32, 1), new.group);
    try std.testing.expectEqual(@as(u8, 0), new.index);
}
test "raw, unknown, control and full groups keep immediate configured parity" {
    var push: [wire.overhead]u8 = undefined;
    var control: [wire.overhead]u8 = undefined;
    const records = [_][]const u8{ record(&push, 8, .push), record(&control, 0, .ack), "raw fec" };
    for (records, 0..) |bytes, i| {
        var capture: Capture = .{};
        defer capture.deinit();
        var encoder = try capture.initEncoder(2);
        defer encoder.deinit();
        if (i != 0) encoder.acknowledge(8);
        try encoder.push(bytes, 0);
        try encoder.updateSpaced(5, 20);
        try std.testing.expectEqual(@as(usize, 3), capture.packets.items.len);
        try std.testing.expect(encoder.check(5) == null);
    }
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    for (0..3) |i| try encoder.push(record(&push, @intCast(8 + i), .push), @intCast(i));
    try std.testing.expectEqual(@as(usize, 5), capture.packets.items.len);
    try std.testing.expect(encoder.check(3) == null);
}
test "failed prompt parity retains selected output despite later ACK proof" {
    var capture: Capture = .{ .fail_at = 2 };
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try std.testing.expectError(error.SystemResources, encoder.updateSpaced(5, 20));
    encoder.acknowledge(9);
    try std.testing.expectEqual(@as(u32, 0), encoder.group);
    try std.testing.expectEqual(@as(u32, 6), encoder.check(6).?);
    try encoder.updateSpaced(6, 20);
    try std.testing.expectEqual(@as(usize, 3), capture.attempts);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
test "failed deferred output cannot be retired as a successfully waiting tail" {
    var capture: Capture = .{ .fail_at = 3 };
    defer capture.deinit();
    var encoder = try capture.initEncoder(3);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try encoder.updateSpaced(5, 20);
    try std.testing.expectError(error.SystemResources, encoder.updateSpaced(25, 20));
    encoder.acknowledge(9);
    try std.testing.expectEqual(@as(u32, 0), encoder.group);
    try encoder.updateSpaced(26, 20);
    try std.testing.expectEqual(@as(usize, 4), capture.attempts);
    try std.testing.expectEqual(@as(u8, 5), (try packet.Header.decode(capture.packets.items[2])).index);
}
test "wrapped parity deadline and policy changes preserve coded retry limits" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), std.math.maxInt(u32) - 2);
    try encoder.updateSpaced(2, 20);
    try std.testing.expectEqual(@as(u32, 22), encoder.check(21).?);
    try std.testing.expectError(error.InvalidFecPolicy, encoder.setParityPolicy(.{ .min_parity_data_shards = 0 }));
    try std.testing.expectEqual(@as(u32, 22), encoder.check(21).?);
    try encoder.setParityPolicy(.{ .min_parity_data_shards = 3 });
    try std.testing.expectEqual(@as(u32, 3), encoder.check(3).?);
    try encoder.updateSpaced(3, 20);
    try std.testing.expectEqual(@as(usize, 3), capture.packets.items.len);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
test "duplicate and backward ACK prefixes cannot qualify link history" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try capture.initEncoder(2);
    defer encoder.deinit();
    encoder.acknowledge(8);
    const state = @import("../policy.zig").state(encoder.frame);
    for (0..32) |i| encoder.acknowledgeLink(8, true, @intCast(i));
    try std.testing.expect(!state.link.ready(32));
    for (0..32) |i| encoder.acknowledgeLink(@intCast(9 + i), true, @intCast(i));
    try std.testing.expect(state.link.ready(32));
    encoder.acknowledgeLink(8, true, 32);
    try std.testing.expectEqual(@as(u32, 40), state.acknowledged.prefix.?);
    try std.testing.expectEqual(@as(u8, 32), state.link.clean);
    encoder.acknowledgeLink(40, false, 33);
    try std.testing.expect(!state.link.ready(33));
}
