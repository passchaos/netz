//! Allocation failures preserve pending encoder groups and cached decoders.
const std = @import("std");
const Encoder = @import("encoder.zig").Encoder;
const Decoder = @import("decoder.zig").Decoder;
const packet = @import("packet.zig");
const policy = @import("policy.zig");
const wire = @import("../wire.zig");
const a = std.testing.allocator;

const Sink = struct {
    count: usize = 0,
    fn emit(context: ?*anyopaque, _: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.count += 1;
    }
};

test "encoder storage allocation failure leaves group and policy unchanged" {
    var sink: Sink = .{};
    var failing = std.testing.FailingAllocator.init(a, .{});
    var encoder = try Encoder.init(failing.allocator(), .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &sink, .send = Sink.emit });
    defer encoder.deinit();
    encoder.acknowledge(0);
    var first: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 7, .command = .push, .window = 128, .sequence = 0 }).encode(&first);
    try encoder.push(&first, 10);
    const state = policy.state(encoder.frame);
    const storage_len = encoder.storage.len;
    try std.testing.expectEqual(@as(usize, 1), encoder.count);
    try std.testing.expectEqual(@as(?u32, 10), encoder.first_at);
    try std.testing.expectEqual(@as(?u32, 1), state.acknowledged.end);
    try std.testing.expectEqual(@as(u32, 10), state.last_push_at);
    try std.testing.expectEqual(@as(u32, 0), state.last_gap_ms);
    try std.testing.expectEqual(@as(usize, 1), sink.count);

    failing.fail_index = failing.alloc_index;
    var second: [wire.overhead + 16]u8 = undefined;
    (wire.Header{ .conv = 7, .command = .push, .window = 128, .sequence = 1, .length = 16 }).encode(second[0..wire.overhead]);
    @memset(second[wire.overhead..], 0x22);
    try std.testing.expectError(error.OutOfMemory, encoder.push(&second, 20));
    try std.testing.expectEqual(@as(usize, 1), encoder.count);
    try std.testing.expectEqual(@as(?u32, 10), encoder.first_at);
    try std.testing.expectEqual(storage_len, encoder.storage.len);
    try std.testing.expectEqual(@as(?u32, 1), state.acknowledged.end);
    try std.testing.expectEqual(@as(u32, 10), state.last_push_at);
    try std.testing.expectEqual(@as(u32, 0), state.last_gap_ms);
    try std.testing.expectEqual(@as(usize, 1), sink.count);

    failing.fail_index = std.math.maxInt(usize);
    try encoder.push(&second, 20);
    try std.testing.expectEqual(@as(usize, 2), encoder.count);
    try std.testing.expectEqual(@as(?u32, 2), state.acknowledged.end);
    try std.testing.expectEqual(@as(u32, 20), state.last_push_at);
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expect(encoder.storage.len > storage_len);
}

fn discard(_: ?*anyopaque, _: []const u8, _: bool) !void {}

fn dataFrame(out: *[packet.header_size + 4]u8, group: u32) []const u8 {
    (packet.Header{ .group = group, .index = 0, .data = 2, .parity = 1 }).encode(out[0..packet.header_size]);
    std.mem.writeInt(u16, out[packet.header_size..][0..2], 4, .little);
    @memcpy(out[packet.header_size + 2 ..][0..2], "ab");
    return out[0 .. packet.header_size + 4];
}

test "decoder new-group allocation failures preserve existing cached groups" {
    const config: @import("decoder.zig").Config = .{ .max_payload = 64, .max_shards = 4 };
    var first_frame: [packet.header_size + 4]u8 = undefined;
    var second_frame: [packet.header_size + 4]u8 = undefined;
    const first = dataFrame(&first_frame, 0);
    const second = dataFrame(&second_frame, 1);
    var probe = std.testing.FailingAllocator.init(a, .{});
    var baseline = try Decoder.init(probe.allocator(), config);
    defer baseline.deinit();
    _ = try baseline.push(first, 0, .{ .receive = discard });
    const before = probe.alloc_index;
    _ = try baseline.push(second, 0, .{ .receive = discard });
    const needed = probe.alloc_index - before;
    try std.testing.expect(needed > 0);

    for (0..needed) |offset| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = before + offset });
        var decoder = try Decoder.init(failing.allocator(), config);
        var cleaned = false;
        defer if (!cleaned) decoder.deinit();
        _ = try decoder.push(first, 0, .{ .receive = discard });
        const retained = decoder.retained_bytes;
        try std.testing.expectEqual(@as(usize, 1), decoder.groups.items.len);
        try std.testing.expectError(error.OutOfMemory, decoder.push(second, 0, .{ .receive = discard }));
        try std.testing.expectEqual(@as(usize, 1), decoder.groups.items.len);
        try std.testing.expectEqual(@as(u32, 0), decoder.groups.items[0].id);
        try std.testing.expectEqual(retained, decoder.retained_bytes);
        try std.testing.expect(decoder.groups.items[0].data_bytes != null);
        failing.fail_index = std.math.maxInt(usize);
        _ = try decoder.push(second, 0, .{ .receive = discard });
        try std.testing.expectEqual(@as(usize, 2), decoder.groups.items.len);
        try std.testing.expectEqual(@as(u32, 1), decoder.groups.items[1].id);
        decoder.deinit();
        cleaned = true;
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}
