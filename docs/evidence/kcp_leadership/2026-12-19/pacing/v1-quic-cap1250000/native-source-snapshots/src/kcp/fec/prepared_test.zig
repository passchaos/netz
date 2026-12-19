const std = @import("std");
const fec = @import("mod.zig");
const packet = @import("packet.zig");
const Delivery = @import("decoder.zig").Delivery;
const Capture = struct {
    bytes: [4][128]u8 = undefined,
    lengths: [4]usize = @splat(0),
    count: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) anyerror!void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        @memcpy(self.bytes[self.count][0..bytes.len], bytes);
        self.lengths[self.count] = bytes.len;
        self.count += 1;
    }
};
const Received = struct {
    called: usize = 0,
    fn receive(context: ?*anyopaque, bytes: []const u8, recovered: bool) anyerror!void {
        const self: *Received = @ptrCast(@alignCast(context.?));
        try std.testing.expectEqualStrings("prepared", bytes);
        try std.testing.expect(recovered);
        self.called += 1;
    }
};
test "borrowed FEC generator survives complete group compaction and reuse" {
    const allocator = std.testing.allocator;
    var codec = try fec.Codec.init(allocator, 3, 2);
    defer codec.deinit();
    var capture: Capture = .{};
    var encoder = try fec.Encoder.initShared(allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.send }, codec);
    defer encoder.deinit();
    var decoder = try fec.Decoder.initShared(allocator, .{ .max_payload = 64, .max_shards = 5 }, codec);
    defer decoder.deinit();
    var received: Received = .{};
    const delivery: Delivery = .{ .context = &received, .receive = Received.receive };
    for (0..2) |group| {
        capture.count = 0;
        try encoder.push("prepared", @intCast(group * 10));
        try encoder.finish();
        // Erase the only actual data packet; known-zero positions plus parity
        // recover it, and compaction must not free the shared generator.
        _ = try decoder.push(capture.bytes[1][0..capture.lengths[1]], @intCast(group * 10 + 5), delivery);
        try std.testing.expectEqual(group + 1, received.called);
        try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    }
}
test "fixed FEC profiles reject equal-size mismatches before allocation or delivery" {
    const allocator = std.testing.allocator;
    var codec = try fec.Codec.init(allocator, 3, 2);
    defer codec.deinit();
    var failing = std.testing.FailingAllocator.init(allocator, .{});
    var decoder = try fec.Decoder.initShared(failing.allocator(), .{ .max_payload = 64, .max_shards = 5 }, codec);
    defer decoder.deinit();
    var bytes: [packet.header_size + 3]u8 = undefined;
    (packet.Header{ .group = 0, .index = 0, .data = 4, .parity = 1, .real_data = 0 }).encode(bytes[0..packet.header_size]);
    std.mem.writeInt(u16, bytes[packet.header_size..][0..2], 3, .little);
    bytes[packet.header_size + 2] = 1;
    var received: Received = .{};
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.InvalidFecPacket, decoder.push(&bytes, 0, .{ .context = &received, .receive = Received.receive }));
    try std.testing.expectEqual(@as(usize, 0), received.called);
    try std.testing.expectEqual(@as(usize, 0), decoder.groups.items.len);
}
