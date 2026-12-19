const std = @import("std");
const fec = @import("../mod.zig");
const Capture = struct {
    frames: [6][128]u8 = undefined,
    lengths: [6]usize = @splat(0),
    count: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) anyerror!void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        @memcpy(self.frames[self.count][0..bytes.len], bytes);
        self.lengths[self.count] = bytes.len;
        self.count += 1;
    }
    fn frame(self: *Capture, index: usize) []const u8 {
        return self.frames[index][0..self.lengths[index]];
    }
};
const Received = struct {
    fail_recovery: bool = true,
    physical: usize = 0,
    recovered: usize = 0,
    fn receive(context: ?*anyopaque, bytes: []const u8, recovered: bool) anyerror!void {
        const self: *Received = @ptrCast(@alignCast(context.?));
        if (recovered) {
            try std.testing.expectEqualStrings("lost", bytes);
            if (self.fail_recovery) return error.InjectedDeliveryFailure;
            self.recovered += 1;
        } else {
            try std.testing.expect(std.mem.eql(u8, bytes, "second") or std.mem.eql(u8, bytes, "third"));
            self.physical += 1;
        }
    }
};

test "packet recovery leaves absent parity untouched across callback failure and retry" {
    const allocator = std.testing.allocator;
    var codec = try fec.Codec.init(allocator, 4, 2);
    defer codec.deinit();
    var capture: Capture = .{};
    var encoder = try fec.Encoder.initShared(allocator, .{ .data_shards = 4, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.send }, codec);
    defer encoder.deinit();
    try encoder.push("lost", 0);
    try encoder.push("second", 0);
    try encoder.push("third", 0);
    try encoder.finish();
    var decoder = try fec.Decoder.initShared(allocator, .{ .max_payload = 64, .max_shards = 6 }, codec);
    defer decoder.deinit();
    var received: Received = .{};
    const delivery: @import("../decoder.zig").Delivery = .{ .context = &received, .receive = Received.receive };
    _ = try decoder.push(capture.frame(1), 1, delivery);
    _ = try decoder.push(capture.frame(2), 1, delivery);
    const group = &decoder.groups.items[0];
    try std.testing.expect(group.data_bytes != null);
    try std.testing.expectEqual(@as(usize, 0), group.shardBytes(5).len);
    try std.testing.expect(!group.present()[5]);
    try std.testing.expectError(error.InjectedDeliveryFailure, decoder.push(capture.frame(3), 2, delivery));
    try std.testing.expect(group.present()[0]);
    try std.testing.expect(!group.present()[5]);
    try std.testing.expectEqual(@as(usize, 0), group.shardBytes(5).len);
    try std.testing.expect(group.shardBytes(0).len > 0);
    try std.testing.expect(!group.completed);
    try std.testing.expectEqual(@as(usize, 2), received.physical);
    try std.testing.expectEqual(@as(usize, 0), received.recovered);
    received.fail_recovery = false;
    try decoder.drain(delivery);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    _ = try decoder.push(capture.frame(4), 3, delivery);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
    try std.testing.expectEqual(@as(u64, 1), decoder.stats.recovered);
}
