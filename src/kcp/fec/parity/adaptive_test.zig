const std = @import("std");
const Encoder = @import("../encoder.zig").Encoder;
const Decoder = @import("../decoder.zig").Decoder;
const packet = @import("../packet.zig");
const wire = @import("../../wire.zig");
const policy = @import("../policy.zig");
const a = std.testing.allocator;

const Capture = struct {
    packets: std.ArrayList([]u8) = .empty,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        const copy = try a.dupe(u8, bytes);
        errdefer a.free(copy);
        try self.packets.append(a, copy);
    }
    fn deinit(self: *Capture) void {
        for (self.packets.items) |bytes| a.free(bytes);
        self.packets.deinit(a);
    }
};
fn record(out: []u8, sequence: u32) []const u8 {
    (wire.Header{ .conv = 42, .command = .push, .sequence = sequence, .window = 256 }).encode(out[0..wire.overhead]);
    return out[0..wire.overhead];
}
const Qualification = enum { qualified, short_clean, single_gap, gap, stale, delivered, raw, multiple_missing };
fn runCase(count: usize, qualification: Qualification, expected_parity: usize) !void {
    var capture: Capture = .{};
    defer capture.deinit();
    const adaptive = qualification != .raw;
    var encoder = try Encoder.init(a, .{ .data_shards = 10, .parity_shards = 3, .max_payload = 64, .max_group_age_ms = 5, .adaptive_partial = adaptive }, .{ .context = &capture, .send = Capture.emit });
    defer encoder.deinit();
    encoder.acknowledge(0);
    var bytes: [wire.overhead]u8 = undefined;
    for (0..count) |i| try encoder.push(record(&bytes, @intCast(i + 1)), 0);
    if (qualification == .qualified or qualification == .single_gap) encoder.acknowledge(@intCast(count));
    const now: u32 = if (qualification == .stale) 1005 else 5;
    const state = policy.state(encoder.frame);
    switch (qualification) {
        .qualified, .raw, .multiple_missing => {
            state.partial.clean = 32;
            state.partial.last_at = now;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.report_prefix = 0;
            state.feedback.remote_gap = 0;
        },
        .short_clean => {
            state.partial.clean = 31;
            state.partial.last_at = now;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.remote_gap = 0;
        },
        .single_gap => {
            state.partial.clean = 32;
            state.partial.last_at = now;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.remote_gap = 1;
        },
        .gap => {
            state.partial.clean = 32;
            state.partial.last_at = now;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.remote_gap = 2;
        },
        .stale => {
            state.partial.clean = 32;
            state.partial.last_at = 0;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.remote_gap = 0;
        },
        .delivered => {
            state.partial.clean = 32;
            state.partial.last_at = now;
            state.feedback.reported = true;
            state.feedback.probe_at = now;
            state.feedback.remote_gap = 0;
            encoder.acknowledge(@intCast(count + 1));
        },
    }
    try encoder.update(now);
    try std.testing.expectEqual(count + expected_parity, capture.packets.items.len);
    for (capture.packets.items[count..]) |frame| {
        const header = try packet.Header.decode(frame);
        try std.testing.expectEqual(@as(u8, @intCast(count)), header.real_data);
        try std.testing.expect(header.index >= 10);
    }
    try std.testing.expectEqual(@as(usize, 0), encoder.count);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
test "qualified clean and single-gap partial groups emit one retention parity" {
    for (1..10) |count| try runCase(count, .qualified, 1);
    for ([_]usize{ 1, 4, 5, 9 }) |count| try runCase(count, .single_gap, 1);
}
test "qualified clean full groups reduce parity while gaps and raw retain full parity" {
    var bytes: [wire.overhead]u8 = undefined;
    for ([_]Qualification{ .qualified, .multiple_missing, .gap, .raw }) |qualification| {
        var capture: Capture = .{};
        defer capture.deinit();
        const adaptive = qualification != .raw;
        var encoder = try Encoder.init(a, .{ .data_shards = 10, .parity_shards = 3, .max_payload = 64, .max_group_age_ms = 5, .adaptive_partial = adaptive }, .{ .context = &capture, .send = Capture.emit });
        defer encoder.deinit();
        encoder.acknowledge(0);
        const state = policy.state(encoder.frame);
        switch (qualification) {
            .qualified, .multiple_missing => {
                state.partial.clean = 32;
                state.partial.last_at = 0;
                state.feedback.reported = true;
                state.feedback.probe_at = 0;
                state.feedback.report_prefix = 0;
                state.feedback.remote_gap = 0;
            },
            .gap => {
                state.partial.clean = 32;
                state.partial.last_at = 0;
                state.feedback.reported = true;
                state.feedback.probe_at = 0;
                state.feedback.report_prefix = 0;
                state.feedback.remote_gap = 2;
            },
            else => {},
        }
        for (0..10) |i| try encoder.push(record(&bytes, @intCast(i + 1)), 0);
        const clean = qualification == .qualified or qualification == .multiple_missing;
        const expected_parity: usize = if (clean) 0 else 3;
        try std.testing.expectEqual(@as(usize, 10 + expected_parity), capture.packets.items.len);
        try std.testing.expectEqual(@as(usize, 0), encoder.count);
        try std.testing.expectEqual(@as(u32, 1), encoder.group);
        if (clean) {
            var decoder = try Decoder.init(a, .{ .max_payload = 64, .max_shards = 13 });
            defer decoder.deinit();
            var delivered: usize = 0;
            const Delivery = struct {
                count: *usize,
                fn accept(context: ?*anyopaque, _: []const u8, recovered: bool) !void {
                    const self: *@This() = @ptrCast(@alignCast(context.?));
                    if (!recovered) self.count.* += 1;
                }
            };
            var delivery = Delivery{ .count = &delivered };
            const callback = @import("../decoder.zig").Delivery{ .context = &delivery, .receive = Delivery.accept };
            for (capture.packets.items) |frame| _ = try decoder.push(frame, 0, callback);
            try std.testing.expectEqual(@as(usize, 10), delivered);
            try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
        } else {
            const parity = try packet.Header.decode(capture.packets.items[10]);
            try std.testing.expectEqual(@as(u8, 10), parity.real_data);
            try std.testing.expectEqual(@as(u8, 10), parity.index);
        }
    }
}
test "unqualified, multi-gap, stale and raw partial groups retain full parity" {
    try runCase(1, .short_clean, 3);
    try runCase(1, .gap, 3);
    try runCase(1, .stale, 3);
    try runCase(1, .raw, 3);
    try runCase(2, .short_clean, 3);
}
test "qualified clean partial groups with multiple unacknowledged records emit one parity" {
    try runCase(4, .multiple_missing, 1);
    try runCase(5, .multiple_missing, 1);
    try runCase(9, .multiple_missing, 1);
}
test "acknowledged partial groups keep one retention-releasing parity" {
    try runCase(1, .delivered, 1);
    try runCase(5, .delivered, 1);
}
test "adaptive partial parity still announces real data and releases receiver storage" {
    var capture: Capture = .{};
    defer capture.deinit();
    var encoder = try Encoder.init(a, .{ .data_shards = 10, .parity_shards = 3, .max_payload = 64, .max_group_age_ms = 5, .adaptive_partial = true }, .{ .context = &capture, .send = Capture.emit });
    defer encoder.deinit();
    encoder.acknowledge(0);
    var bytes: [wire.overhead]u8 = undefined;
    try encoder.push(record(&bytes, 1), 0);
    encoder.acknowledge(1);
    const state = policy.state(encoder.frame);
    state.partial.clean = 32;
    state.partial.last_at = 5;
    state.feedback.reported = true;
    state.feedback.probe_at = 5;
    state.feedback.remote_gap = 0;
    try encoder.update(5);
    try std.testing.expectEqual(@as(usize, 2), capture.packets.items.len);
    var decoder = try Decoder.init(a, .{ .max_payload = 64 });
    defer decoder.deinit();
    var delivered: usize = 0;
    const Delivery = struct {
        count: *usize,
        fn accept(context: ?*anyopaque, _: []const u8, recovered: bool) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!recovered) self.count.* += 1;
        }
    };
    var delivery = Delivery{ .count = &delivered };
    const callback = @import("../decoder.zig").Delivery{ .context = &delivery, .receive = Delivery.accept };
    _ = try decoder.push(capture.packets.items[0], 0, callback);
    try std.testing.expect(decoder.retained_bytes > 0);
    _ = try decoder.push(capture.packets.items[1], 5, callback);
    try std.testing.expectEqual(@as(usize, 1), delivered);
    try std.testing.expectEqual(@as(usize, 0), decoder.retained_bytes);
}
