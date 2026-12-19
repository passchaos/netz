const std = @import("std");
const State = @import("acknowledged.zig").State;
const wire = @import("../wire.zig");
fn record(out: []u8, sequence: u32, command: wire.Command) []const u8 {
    (wire.Header{ .conv = 42, .command = command, .sequence = sequence, .window = 256 }).encode(out[0..wire.overhead]);
    return out[0..wire.overhead];
}
test "ACK proof requires every PUSH and ignores backward progress across wrap" {
    var state: State = .{};
    var bytes: [wire.overhead]u8 = undefined;
    state.observe(record(&bytes, 8, .push));
    try std.testing.expect(!state.delivered());
    // Enabling tracking midway through a raw group cannot prove its prefix.
    var late = state;
    late.acknowledge(10);
    late.observe(record(&bytes, 9, .push));
    try std.testing.expect(!late.delivered());
    state.reset();
    state.acknowledge(8);
    state.observe(record(&bytes, 8, .push));
    try std.testing.expect(!state.delivered());
    state.acknowledge(9);
    try std.testing.expect(state.delivered());
    state.observe(record(&bytes, 9, .push));
    try std.testing.expect(!state.delivered());
    var wrapped: State = .{};
    wrapped.acknowledge(std.math.maxInt(u32) - 1);
    wrapped.observe(record(&bytes, std.math.maxInt(u32), .push));
    wrapped.acknowledge(0);
    try std.testing.expect(wrapped.delivered());
    wrapped.reset();
    wrapped.observe(record(&bytes, 0, .push));
    wrapped.acknowledge(std.math.maxInt(u32));
    try std.testing.expect(!wrapped.delivered());
    wrapped.acknowledge(1);
    try std.testing.expect(wrapped.delivered());
}
test "ACK proof preserves controls and malformed or unknown FEC records" {
    var state: State = .{};
    state.acknowledge(9);
    var bytes: [wire.overhead]u8 = undefined;
    state.observe(record(&bytes, 8, .push));
    state.observe(record(&bytes, 0, .window_tell));
    try std.testing.expect(!state.delivered());
    state.reset();
    state.observe(record(&bytes, 8, .push));
    state.observe("raw FEC");
    try std.testing.expect(!state.delivered());
    state.reset();
    state.observe(record(&bytes, 8, .push));
    try std.testing.expect(state.delivered());
}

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
        for (self.packets.items) |p| std.testing.allocator.free(p);
        self.packets.deinit(std.testing.allocator);
    }
};
const Delivery = struct {
    count: usize = 0,
    sequence: u32 = 0,
    fn receive(context: ?*anyopaque, bytes: []const u8, recovered: bool) !void {
        try std.testing.expect(recovered);
        return accept(context, bytes, recovered);
    }
    fn accept(context: ?*anyopaque, bytes: []const u8, _: bool) !void {
        const self: *Delivery = @ptrCast(@alignCast(context.?));
        self.count += 1;
        self.sequence = (try wire.Header.decode(bytes)).sequence;
    }
};
test "one ACK-proven parity releases the receiver's partial-group storage" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try @import("encoder.zig").Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.emit });
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    encoder.acknowledge(9);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
    var decoder = try @import("decoder.zig").Decoder.init(std.testing.allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivery: Delivery = .{};
    _ = try decoder.push(capture.packets.items[0], 0, .{ .context = &delivery, .receive = Delivery.accept });
    try std.testing.expect(decoder.retained_bytes > 0);
    _ = try decoder.push(capture.packets.items[1], 1, .{ .context = &delivery, .receive = Delivery.accept });
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    try std.testing.expectEqual(@as(usize, 1), delivery.count);
}
test "ACK-proven retirement preserves unacknowledged data recovery in the next group" {
    const Encoder = @import("encoder.zig").Encoder;
    const Decoder = @import("decoder.zig").Decoder;
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.emit });
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    encoder.acknowledge(9);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
    try encoder.push(record(&bytes, 9, .push), 10);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 5), capture.packets.items.len);
    var decoder = try Decoder.init(std.testing.allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivery: Delivery = .{};
    // Erase the new group's systematic packet and recover from parity only.
    for (capture.packets.items[3..]) |packet| _ = try decoder.push(packet, 10, .{ .context = &delivery, .receive = Delivery.receive });
    try std.testing.expectEqual(@as(usize, 1), delivery.count);
    try std.testing.expectEqual(@as(u32, 9), delivery.sequence);
}
test "already generated parity resumes after output failure despite later ACK proof" {
    const Encoder = @import("encoder.zig").Encoder;
    var capture: Capture = .{ .fail_at = 2 };
    defer capture.deinit();
    var encoder = try Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.emit });
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 8, .push), 0);
    try std.testing.expectError(error.SystemResources, encoder.finish());
    try std.testing.expect(encoder.parity_ready);
    encoder.acknowledge(9);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 3), capture.attempts);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
