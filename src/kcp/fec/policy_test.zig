const std = @import("std");
const fec = @import("mod.zig");
const Config = @import("encoder.zig").Config;
const a = std.testing.allocator;
const Frames = struct {
    packets: std.ArrayList([]u8) = .empty,
    calls: usize = 0,
    fail_on: ?usize = null,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Frames = @ptrCast(@alignCast(context.?));
        const call = self.calls;
        self.calls += 1;
        if (self.fail_on == call) return error.OutputUnavailable;
        const copy = try a.dupe(u8, bytes);
        errdefer a.free(copy);
        try self.packets.append(a, copy);
    }
    fn deinit(self: *Frames) void {
        for (self.packets.items) |p| a.free(p);
        self.packets.deinit(a);
    }
};
const messages = [_][]const u8{ &.{ 1, 11, 12 }, &.{ 2, 21, 22, 23 }, &.{ 3, 31, 32, 33, 34 } };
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
fn discard(_: ?*anyopaque, _: []const u8, _: bool) !void {}

test "FEC parity policy retains prior data gap when enabled mid-group and rejects invalid updates" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try encoder.push(messages[1], 10);
    const custom: fec.ParityPolicy = .{ .min_parity_data_shards = 2, .skip_parity_gap_ms = 5 };
    try encoder.setParityPolicy(custom);
    for ([_]fec.ParityPolicy{ .{ .min_parity_data_shards = 0 }, .{ .min_parity_data_shards = 4 }, .{ .skip_parity_gap_ms = 60001 } }) |invalid| {
        try std.testing.expectError(error.InvalidFecPolicy, encoder.setParityPolicy(invalid));
        try std.testing.expectEqual(custom, encoder.parityPolicy());
    }
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 2), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}

test "FEC maximum output frames preserve policy metadata across coding and groups" {
    var frames: Frames = .{};
    defer frames.deinit();
    for ([_]u16{ 1, 64 }) |max_payload| {
        const custom: fec.ParityPolicy = .{ .min_parity_data_shards = 1, .skip_parity_gap_ms = 60000 };
        var encoder = try fec.Encoder.init(a, .{ .data_shards = 1, .parity_shards = 2, .max_payload = max_payload, .skip_parity_gap_ms = custom.skip_parity_gap_ms }, .{ .context = &frames, .send = Frames.emit });
        defer encoder.deinit();
        const payload: [64]u8 = @splat(0xee);
        const start = frames.packets.items.len;
        try encoder.push(payload[0..max_payload], 0);
        try std.testing.expectEqual(custom, encoder.parityPolicy());
        try encoder.push(payload[0..max_payload], 60000);
        try std.testing.expectEqual(custom, encoder.parityPolicy());
        try std.testing.expectEqual(start + 6, frames.packets.items.len);
        for (frames.packets.items[start..]) |frame| try std.testing.expectEqual(@as(usize, max_payload) + fec.packet.overhead, frame.len);
    }
}

test "FEC gap policy handles clock and group wrap without suppressing singleton protection" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .skip_parity_gap_ms = 5 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    encoder.group = std.math.maxInt(u32);
    try encoder.push(messages[0], 0xfffffffd);
    try encoder.push(messages[1], 2);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 2), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 0), encoder.group);
    try std.testing.expectEqual(std.math.maxInt(u32), (try fec.packet.Header.decode(frames.packets.items[1])).group);

    // The long gap from the prior group is irrelevant to a singleton.
    try encoder.push(messages[0], 1000);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 5), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 0), (try fec.packet.Header.decode(frames.packets.items[4])).group);
    try std.testing.expectEqual(@as(u8, 1), (try fec.packet.Header.decode(frames.packets.items[4])).real_data);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var received: Received = .{ .expected = messages[0..1] };
    _ = try decoder.push(frames.packets.items[3], 1000, received.callback());
    try std.testing.expectEqual(@as(usize, 1), received.recovered);

    // A four millisecond wrapping gap still emits all parity.
    try encoder.push(messages[0], 0xfffffffe);
    try encoder.push(messages[1], 2);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 9), frames.packets.items.len);
}

test "FEC policy changes preserve parity already committed across failed output" {
    var frames: Frames = .{ .fail_on = 2 };
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try encoder.push(messages[1], 10);
    try std.testing.expectError(error.OutputUnavailable, encoder.finish());
    try std.testing.expect(encoder.parity_ready);
    try std.testing.expectEqual(@as(usize, 1), encoder.parity_cursor);
    // New policy applies to future coding; remaining parity keeps its identity.
    try encoder.setParityPolicy(.{ .min_parity_data_shards = 3, .skip_parity_gap_ms = 1 });
    try encoder.update(10);
    try std.testing.expectEqual(@as(usize, 3), frames.packets.items.len);
    const remaining = try fec.packet.Header.decode(frames.packets.items[2]);
    try std.testing.expectEqual(@as(u32, 0), remaining.group);
    try std.testing.expectEqual(@as(u8, 4), remaining.index);
    try std.testing.expectEqual(@as(u8, 2), remaining.real_data);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var received: Received = .{ .expected = messages[0..2] };
    _ = try decoder.push(frames.packets.items[0], 10, received.callback());
    _ = try decoder.push(frames.packets.items[2], 10, received.callback());
    try std.testing.expectEqual(@as(usize, 2), received.count);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
    try encoder.push(messages[2], 20);
    try encoder.finish();
    try std.testing.expectEqual(@as(usize, 4), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 2), encoder.group);
}

test "FEC parity skip after failed systematic output advances identity without coding" {
    var frames: Frames = .{ .fail_on = 0 };
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .min_parity_data_shards = 3 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try std.testing.expectError(error.OutputUnavailable, encoder.push(messages[0], 0));
    try encoder.update(5);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
    try std.testing.expectEqual(@as(usize, 0), frames.packets.items.len);
    try std.testing.expect(encoder.check(5) == null);
    for (messages) |m| try encoder.push(m, 10);
    try std.testing.expectEqual(@as(usize, 5), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 1), (try fec.packet.Header.decode(frames.packets.items[0])).group);
}

test "FEC encoder policy validation bounds" {
    var frames: Frames = .{};
    defer frames.deinit();
    const output = @import("../session.zig").Output{ .context = &frames, .send = Frames.emit };
    const invalid = [_]Config{
        .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .min_parity_data_shards = 0 },
        .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .min_parity_data_shards = 4 },
        .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .skip_parity_gap_ms = 60001 },
        .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 0 },
        .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 60001 },
    };
    for (invalid) |config| {
        try std.testing.expectError(error.InvalidFecConfig, fec.Encoder.init(a, config, output));
    }
    var valid = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 60000, .min_parity_data_shards = 3, .skip_parity_gap_ms = 60000 }, output);
    valid.deinit();
}

test "FEC partial groups below the parity threshold emit data only and full groups keep all parity" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .min_parity_data_shards = 3 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try std.testing.expectEqual(@as(usize, 1), frames.packets.items.len);
    try encoder.update(5);
    try std.testing.expectEqual(@as(usize, 1), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
    try std.testing.expectEqual(@as(usize, 0), encoder.count);
    for (messages) |m| try encoder.push(m, 10);
    try std.testing.expectEqual(@as(usize, 6), frames.packets.items.len);
    const first = try fec.packet.Header.decode(frames.packets.items[0]);
    try std.testing.expectEqual(@as(u32, 0), first.group);
    try std.testing.expectEqual(@as(u8, 0), first.real_data);
    const parity = try fec.packet.Header.decode(frames.packets.items[4]);
    try std.testing.expectEqual(@as(u32, 1), parity.group);
    try std.testing.expectEqual(@as(u8, 3), parity.index);
    try std.testing.expectEqual(@as(u8, 3), parity.real_data);
    var partial = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer partial.deinit();
    _ = try partial.push(frames.packets.items[0], 5, .{ .receive = discard });
    try std.testing.expectEqual(@as(usize, 1), partial.groups.items.len);
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var received: Received = .{ .expected = &messages };
    _ = try decoder.push(frames.packets.items[1], 10, received.callback());
    _ = try decoder.push(frames.packets.items[3], 10, received.callback());
    _ = try decoder.push(frames.packets.items[4], 10, received.callback());
    try std.testing.expectEqual(@as(usize, 3), received.count);
    try std.testing.expectEqual(@as(usize, 1), received.recovered);
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
}

test "FEC parity policy skips non-contiguous full and partial groups" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 2, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 5, .min_parity_data_shards = 1, .skip_parity_gap_ms = 500 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try encoder.push(messages[1], 499);
    try std.testing.expectEqual(@as(usize, 4), frames.packets.items.len);
    try encoder.push(messages[0], 1000);
    try encoder.push(messages[1], 1500);
    try std.testing.expectEqual(@as(usize, 6), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 2), encoder.group);
    var partial = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 5, .min_parity_data_shards = 1, .skip_parity_gap_ms = 500 }, .{ .context = &frames, .send = Frames.emit });
    defer partial.deinit();
    try partial.push(messages[0], 2000);
    try partial.push(messages[1], 2600);
    try partial.update(2605);
    try std.testing.expectEqual(@as(usize, 8), frames.packets.items.len);
    try partial.push(messages[0], 3000);
    try partial.push(messages[1], 3100);
    try partial.update(3105);
    try std.testing.expectEqual(@as(usize, 12), frames.packets.items.len);
}

test "FEC policy timing changes move pending group deadlines earlier and later" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64, .max_group_age_ms = 50 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 100);
    try std.testing.expectEqual(@as(?u32, 150), encoder.check(100));
    try encoder.update(149);
    try std.testing.expectEqual(@as(usize, 1), frames.packets.items.len);
    encoder.config.max_group_age_ms = 10;
    try std.testing.expectEqual(@as(?u32, 110), encoder.check(100));
    try encoder.update(109);
    try std.testing.expectEqual(@as(usize, 1), frames.packets.items.len);
    try encoder.update(110);
    try std.testing.expectEqual(@as(usize, 3), frames.packets.items.len);
    try encoder.push(messages[1], 200);
    try std.testing.expectEqual(@as(?u32, 210), encoder.check(200));
    encoder.config.max_group_age_ms = 100;
    try std.testing.expectEqual(@as(?u32, 300), encoder.check(200));
    try encoder.update(299);
    try std.testing.expectEqual(@as(usize, 4), frames.packets.items.len);
    try encoder.update(300);
    try std.testing.expectEqual(@as(usize, 6), frames.packets.items.len);
    try encoder.push(messages[2], 400);
    try encoder.setParityPolicy(.{ .min_parity_data_shards = 3 });
    try encoder.update(500);
    try std.testing.expectEqual(@as(usize, 7), frames.packets.items.len);
    try std.testing.expectEqual(@as(u32, 3), encoder.group);
}

test "FEC receiver retention changes expire existing groups at the new age" {
    var frames: Frames = .{};
    defer frames.deinit();
    var encoder = try fec.Encoder.init(a, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &frames, .send = Frames.emit });
    defer encoder.deinit();
    try encoder.push(messages[0], 0);
    try encoder.finish();
    try std.testing.expect(frames.packets.items.len >= 1);
    const data_frame = frames.packets.items[0];
    var decoder = try fec.Decoder.init(a, .{ .max_payload = 64, .max_age_ms = 100 });
    defer decoder.deinit();
    _ = try decoder.push(data_frame, 0, .{ .receive = discard });
    try std.testing.expectEqual(@as(usize, 1), decoder.groups.items.len);
    try std.testing.expectEqual(@as(?u32, 100), decoder.check(0));
    decoder.config.max_age_ms = 20;
    try std.testing.expectEqual(@as(?u32, 20), decoder.check(0));
    decoder.expire(19);
    try std.testing.expectEqual(@as(usize, 1), decoder.groups.items.len);
    decoder.expire(20);
    try std.testing.expectEqual(@as(usize, 0), decoder.groups.items.len);
    try std.testing.expectEqual(@as(u64, 1), decoder.stats.expired_groups);
    var longer = try fec.Decoder.init(a, .{ .max_payload = 64, .max_age_ms = 20 });
    defer longer.deinit();
    _ = try longer.push(data_frame, 100, .{ .receive = discard });
    try std.testing.expectEqual(@as(?u32, 120), longer.check(100));
    longer.config.max_age_ms = 100;
    try std.testing.expectEqual(@as(?u32, 200), longer.check(100));
    longer.expire(199);
    try std.testing.expectEqual(@as(usize, 1), longer.groups.items.len);
    longer.expire(200);
    try std.testing.expectEqual(@as(usize, 0), longer.groups.items.len);
}
