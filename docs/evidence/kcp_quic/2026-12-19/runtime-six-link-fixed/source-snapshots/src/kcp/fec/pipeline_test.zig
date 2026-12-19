//! End-to-end ARQ over authenticated FEC packets with erased datagrams.
const std = @import("std");
const kcp = @import("../mod.zig");
const a = std.testing.allocator;
const Wire = struct {
    crypto: *kcp.crypto.Context,
    packets: std.ArrayList([]u8) = .empty,
    fn emit(context: ?*anyopaque, plain: []const u8) !void {
        const self: *Wire = @ptrCast(@alignCast(context.?));
        var buffer: [1280]u8 = undefined;
        const encrypted = try self.crypto.seal(&buffer, .data, plain);
        const copy = try a.dupe(u8, encrypted);
        errdefer a.free(copy);
        try self.packets.append(a, copy);
    }
    fn deinit(self: *Wire) void {
        for (self.packets.items) |p| a.free(p);
        self.packets.deinit(a);
    }
};
fn encode(context: ?*anyopaque, data: []const u8) !void {
    const encoder: *kcp.fec.Encoder = @ptrCast(@alignCast(context.?));
    try encoder.push(data, 0);
}
fn discard(_: ?*anyopaque, _: []const u8) !void {}
fn input(context: ?*anyopaque, data: []const u8, _: bool) !void {
    const core: *kcp.Session = @ptrCast(@alignCast(context.?));
    try core.inputAt(data, 0);
}
test "ARQ delivery survives erased encrypted FEC packets without duplicates" {
    var client = try kcp.crypto.Context.init([_]u8{0x42} ** 32, [_]u8{0x11} ** 32, [_]u8{0x22} ** 32, 42, .aes_256_gcm, .client, .{});
    defer client.deinit();
    var server = try kcp.crypto.Context.init([_]u8{0x42} ** 32, [_]u8{0x11} ** 32, [_]u8{0x22} ** 32, 42, .aes_256_gcm, .server, .{});
    defer server.deinit();
    var wire: Wire = .{ .crypto = &client };
    defer wire.deinit();
    var encoder = try kcp.fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &wire, .send = Wire.emit });
    defer encoder.deinit();
    var sender = try kcp.Session.init(a, 42, .{ .mtu = 64, .congestion_control = false }, .{ .context = &encoder, .send = encode });
    defer sender.deinit();
    var receiver = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 1 }, .{ .send = discard });
    defer receiver.deinit();
    const expected = [_][]const u8{ "one", "four", "third" };
    for (expected) |m| try sender.send(m);
    try sender.update(0);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 4), wire.packets.items.len);
    var decoder = try kcp.fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var plain: [1280]u8 = undefined;
    var index = wire.packets.items.len;
    // Erase the first systematic datagram; reverse all remaining arrivals.
    while (index > 1) {
        index -= 1;
        const opened = try server.open(&plain, wire.packets.items[index]);
        _ = try decoder.push(opened.bytes, 0, .{ .context = &receiver, .receive = input });
    }
    var output: [32]u8 = undefined;
    for (expected) |m| try std.testing.expectEqualSlices(u8, m, output[0..try receiver.recv(&output)]);
    try std.testing.expect(receiver.peekSize() == null);
    try std.testing.expect(decoder.stats.recovered > 0);
    try std.testing.expectError(error.Replay, server.open(&plain, wire.packets.items[3]));
}

test "ARQ retransmission recovers erased encrypted data when policy skips partial parity" {
    var client = try kcp.crypto.Context.init([_]u8{0x42} ** 32, [_]u8{0x11} ** 32, [_]u8{0x22} ** 32, 42, .aes_256_gcm, .client, .{});
    defer client.deinit();
    var server = try kcp.crypto.Context.init([_]u8{0x42} ** 32, [_]u8{0x11} ** 32, [_]u8{0x22} ** 32, 42, .aes_256_gcm, .server, .{});
    defer server.deinit();
    var wire: Wire = .{ .crypto = &client };
    defer wire.deinit();
    var encoder = try kcp.fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .min_parity_data_shards = 3 }, .{ .context = &wire, .send = Wire.emit });
    defer encoder.deinit();
    var sender = try kcp.Session.init(a, 42, .{ .mtu = 64, .congestion_control = false }, .{ .context = &encoder, .send = encode });
    defer sender.deinit();
    var receiver = try kcp.Session.init(a, 42, .{ .ack_flush_threshold = 1 }, .{ .send = discard });
    defer receiver.deinit();
    try sender.send("retry");
    try sender.update(0);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 1), wire.packets.items.len);
    // Erase the only original packet. No parity is available in this group.
    try std.testing.expect(receiver.peekSize() == null);
    try sender.update(1000);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 2), wire.packets.items.len);
    var decoder = try kcp.fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var plain: [1280]u8 = undefined;
    const retransmit = try server.open(&plain, wire.packets.items[1]);
    try std.testing.expectEqual(@as(u32, 1), (try kcp.fec.packet.Header.decode(retransmit.bytes)).group);
    _ = try decoder.push(retransmit.bytes, 200, .{ .context = &receiver, .receive = input });
    var output: [32]u8 = undefined;
    try std.testing.expectEqualStrings("retry", output[0..try receiver.recv(&output)]);
    try std.testing.expectEqual(@as(u64, 0), decoder.stats.recovered);
    // A delayed original retains normal ARQ duplicate suppression.
    const late = try server.open(&plain, wire.packets.items[0]);
    _ = try decoder.push(late.bytes, 200, .{ .context = &receiver, .receive = input });
    try std.testing.expect(receiver.peekSize() == null);
}
