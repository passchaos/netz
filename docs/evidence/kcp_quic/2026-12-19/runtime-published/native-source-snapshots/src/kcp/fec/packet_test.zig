const std = @import("std");
const fec = @import("mod.zig");
const a = std.testing.allocator;
const Frames = struct {
    packets: std.ArrayList([]u8) = .empty,
    fail: bool = false,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Frames = @ptrCast(@alignCast(context.?));
        if (self.fail) return error.OutputUnavailable;
        const copy = try a.dupe(u8, bytes);
        errdefer a.free(copy);
        try self.packets.append(a, copy);
    }
    fn deinit(self: *Frames) void {
        for (self.packets.items) |p| a.free(p);
        self.packets.deinit(a);
    }
};
const Received = struct {
    expected: []const []const u8,
    seen: [32]bool = @splat(false),
    count: usize = 0,
    recovered: usize = 0,
    fn receive(context: ?*anyopaque, bytes: []const u8, recovered: bool) !void {
        const self: *Received = @ptrCast(@alignCast(context.?));
        if (bytes.len == 0 or bytes[0] == 0 or bytes[0] > self.expected.len) return error.InvalidPayload;
        const i = bytes[0] - 1;
        try std.testing.expect(!self.seen[i]);
        try std.testing.expectEqualSlices(u8, self.expected[i], bytes);
        self.seen[i] = true;
        self.count += 1;
        if (recovered) self.recovered += 1;
    }
    fn callback(self: *Received) @import("decoder.zig").Delivery {
        return .{ .context = self, .receive = receive };
    }
};
const messages = [_][]const u8{ &.{ 1, 11, 12 }, &.{ 2, 21, 22, 23 }, &.{ 3, 31, 32, 33, 34 } };
test "FEC recovers every bounded erasure pattern with reordering and duplicates" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    for (messages) |m| try encoder.push(m, 0);
    try std.testing.expectEqual(@as(usize, 5), frames.packets.items.len);
    for (0..32) |mask| {
        if (@popCount(mask) > 2) continue;
        var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
        defer decoder.deinit();
        var received: Received = .{ .expected = &messages };
        var i = frames.packets.items.len;
        while (i > 0) {
            i -= 1;
            if (mask & (@as(usize, 1) << @intCast(i)) != 0) continue;
            _ = try decoder.push(frames.packets.items[i], 0, received.callback());
            _ = try decoder.push(frames.packets.items[i], 0, received.callback());
        }
        try std.testing.expectEqual(@as(usize, 3), received.count);
        try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    }
}
test "partial deadline groups recover without transmitting dummy data" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 5 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0xfffffffe);
    try std.testing.expectEqual(@as(?u32, 3), encoder.check(0xfffffffe));
    try encoder.update(2);
    try std.testing.expectEqual(@as(usize, 1), frames.packets.items.len);
    try encoder.update(3);
    try std.testing.expectEqual(@as(usize, 3), frames.packets.items.len);
    const header = try fec.packet.Header.decode(frames.packets.items[1]);
    try std.testing.expectEqual(@as(u8, 1), header.real_data);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var received: Received = .{ .expected = messages[0..1] };
    _ = try decoder.push(frames.packets.items[1], 3, received.callback());
    try std.testing.expectEqual(@as(usize, 1), received.count);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
}
test "FEC output errors consume indices and pending parity resumes" {
    var frames: Frames = .{ .fail = true };
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 1, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try std.testing.expectError(error.OutputUnavailable, encoder.push(messages[0], 0));
    try std.testing.expectEqual(@as(usize, 1), encoder.count);
    frames.fail = false;
    try encoder.update(0);
    try std.testing.expectEqual(@as(usize, 2), frames.packets.items.len);
    try std.testing.expectEqual(@as(u8, 1), (try fec.packet.Header.decode(frames.packets.items[0])).index);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
test "encoder parity rows match full codec encoding without retained parity storage" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 4, .parity_shards = 3, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try encoder.push(messages[1], 0);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 4 * 6), encoder.storage.len);
    try std.testing.expectEqual(@as(usize, 5), frames.packets.items.len);
    var buffers: [7][6]u8 = @splat(@splat(0));
    for (messages[0..2], 0..) |message, i| {
        std.mem.writeInt(u16, buffers[i][0..2], @intCast(message.len + 2), .little);
        @memcpy(buffers[i][2..][0..message.len], message);
    }
    var shards: [7][]u8 = undefined;
    for (&shards, 0..) |*shard, i| shard.* = &buffers[i];
    var codec = try fec.Codec.init(a, 4, 3);
    defer codec.deinit();
    try codec.encodePrefixLimited(&shards, 2, 3);
    for (0..3) |row| {
        const frame = frames.packets.items[2 + row];
        const header = try fec.packet.Header.decode(frame);
        try std.testing.expectEqual(@as(u8, 4 + @as(u8, @intCast(row))), header.index);
        try std.testing.expectEqual(@as(u8, 2), header.real_data);
        try std.testing.expectEqualSlices(u8, &buffers[4 + row], frame[fec.packet.header_size..]);
    }
}
test "decoder allocates group array capacity only as groups arrive" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64, .max_groups = 2, .max_age_ms = 5 });
    defer decoder.deinit();
    try std.testing.expectEqual(@as(usize, 0), decoder.groups.capacity);
    for (0..3) |i| {
        try encoder.push(messages[0], @intCast(i));
        try encoder.finish();
        const offset = i * 3;
        _ = try decoder.push(frames.packets.items[offset], @intCast(i), .{ .receive = discard });
        try std.testing.expect(decoder.groups.items.len <= 2);
        try std.testing.expect(decoder.groups.capacity <= 2);
    }
    try std.testing.expect(decoder.groups.capacity > 0);
}
test "FEC caches obey group byte expiry and adaptive profile limits" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64, .max_shards = 8, .max_groups = 2, .max_retained_bytes = 1500, .max_age_ms = 5 });
    defer decoder.deinit();
    for (0..4) |i| {
        try encoder.push(messages[0], @intCast(i));
        try encoder.finish();
    }
    const Sink = struct {
        fn receive(_: ?*anyopaque, bytes: []const u8, _: bool) !void {
            try std.testing.expectEqualSlices(u8, messages[0], bytes);
        }
    };
    for (0..4) |i| {
        const offset = i * 3;
        _ = try decoder.push(frames.packets.items[offset], @intCast(i), .{ .receive = Sink.receive });
        try std.testing.expect(decoder.groups.items.len <= 2);
        try std.testing.expect(decoder.retained_bytes <= 1500);
    }
    try std.testing.expect(decoder.stats.evicted_groups > 0);
    decoder.expire(9);
    try std.testing.expectEqual(@as(usize, 0), decoder.groups.items.len);
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
    var other = try fec.Encoder.init(a, .{ .data_shards = 2, .parity_shards = 1, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer other.deinit();
    other.group = 10;
    const start = frames.packets.items.len;
    try other.push(messages[0], 10);
    try other.finish();
    _ = try decoder.push(frames.packets.items[start], 10, .{ .receive = Sink.receive });
}
fn discard(_: ?*anyopaque, _: []const u8, _: bool) !void {}
fn allocationCase(allocator: std.mem.Allocator) !void {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    for (messages) |m| try encoder.push(m, 0);
    var decoder = try fec.Decoder.init(allocator, .{ .max_payload = 64 });
    defer decoder.deinit();
    for (frames.packets.items[1..]) |p| _ = try decoder.push(p, 0, .{ .receive = discard });
}
test "FEC group and decode allocation failures release retained state" {
    try std.testing.checkAllAllocationFailures(a, allocationCase, .{});
}

test "partial groups zero unused data from earlier full groups" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    for (messages) |m| try encoder.push(m, 0);
    const last = [_]u8{ 4, 41, 42 };
    try encoder.push(&last, 1);
    try encoder.finish();
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    const Sink = struct {
        fn receive(_: ?*anyopaque, bytes: []const u8, recovered: bool) !void {
            try std.testing.expect(recovered);
            try std.testing.expectEqualSlices(u8, &.{ 4, 41, 42 }, bytes);
        }
    };
    _ = try decoder.push(frames.packets.items[6], 1, .{ .receive = Sink.receive });
    try std.testing.expectEqual(@as(u64, 1), decoder.stats.recovered);
}
test "conflicting group metadata and duplicate payload cannot poison cache" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    _ = try decoder.push(frames.packets.items[0], 0, .{ .receive = discard });
    const before = decoder.retained_bytes;
    var bad: [128]u8 = undefined;
    const source = frames.packets.items[0];
    @memcpy(bad[0..source.len], source);
    bad[4] = 9;
    bad[5] = 10;
    bad[6] = 3;
    try std.testing.expectError(error.InvalidFecGroup, decoder.push(bad[0..source.len], 0, .{ .receive = discard }));
    @memcpy(bad[0..source.len], source);
    bad[source.len - 1] ^= 1;
    try std.testing.expectError(error.InvalidFecGroup, decoder.push(bad[0..source.len], 0, .{ .receive = discard }));
    try std.testing.expectEqual(before, decoder.retained_bytes);
    try std.testing.expectEqual(@as(u64, 1), decoder.stats.deliveries);
}
test "encoder storage grows with observed shards and preserves earlier payloads" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try std.testing.expectEqual(@as(usize, 3 * 5), encoder.storage.len);
    try encoder.push(messages[1], 0);
    try std.testing.expectEqual(@as(usize, 3 * 6), encoder.storage.len);
    try encoder.finish();
    try std.testing.expect(encoder.storage.len <= 3 * 66);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var received: Received = .{ .expected = messages[0..2] };
    for (frames.packets.items[1..]) |p| _ = try decoder.push(p, 0, received.callback());
    try std.testing.expectEqual(@as(usize, 2), received.count);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
}
