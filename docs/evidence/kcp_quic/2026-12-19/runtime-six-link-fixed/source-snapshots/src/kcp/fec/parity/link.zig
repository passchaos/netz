//! Bounded evidence that the recent authenticated ARQ path is stable.
const wire = @import("../../wire.zig");
pub const State = struct {
    clean: u8 = 0,
    last_ack_at: u32 = 0,
    retransmits: u64 = 0,
    pub fn clear(self: *align(1) State) void {
        self.clean = 0;
    }
    pub fn progress(self: *align(1) State, steady: bool, now_ms: u32) void {
        if (!steady) return self.clear();
        const age = wire.diff(now_ms, self.last_ack_at);
        if (self.clean != 0 and (age < 0 or age > 1000)) self.clear();
        self.clean = @min(32, self.clean + 1);
        self.last_ack_at = now_ms;
    }
    pub fn transmissions(self: *align(1) State, count: u64) bool {
        if (count == self.retransmits) return false;
        self.retransmits = count;
        self.clear();
        return true;
    }
    pub fn ready(self: *align(1) State, now_ms: u32) bool {
        const age = wire.diff(now_ms, self.last_ack_at);
        if (age < 0 or age > 1000) self.clear();
        return self.clean == 32;
    }
};
test "idle progress requires fresh clean qualification" {
    const std = @import("std");
    var link: State = .{};
    for (0..31) |_| link.progress(true, 100);
    link.progress(true, 1101);
    try std.testing.expect(!link.ready(1101));
    try std.testing.expectEqual(@as(u8, 1), link.clean);
    for (0..31) |i| link.progress(true, @intCast(1102 + i));
    try std.testing.expect(link.ready(1133));
}
test "stable link qualification resets after recovery, retransmission and idle expiry" {
    const std = @import("std");
    var link: State = .{};
    for (0..31) |i| link.progress(true, @intCast(i));
    try std.testing.expect(!link.ready(31));
    link.progress(true, 31);
    try std.testing.expect(link.ready(31));
    link.progress(false, 32);
    try std.testing.expect(!link.ready(32));
    for (0..32) |i| link.progress(true, @intCast(40 + i));
    try std.testing.expect(link.ready(72));
    try std.testing.expect(link.transmissions(1));
    try std.testing.expect(!link.ready(72));
    try std.testing.expect(!link.transmissions(1));
    for (0..32) |_| link.progress(true, 100);
    try std.testing.expect(link.ready(1100));
    try std.testing.expect(!link.ready(1101));
}
test "stable link age comparison survives clock wrap and rejects stale clock reads" {
    const std = @import("std");
    var link: State = .{};
    for (0..32) |_| link.progress(true, std.math.maxInt(u32) - 5);
    try std.testing.expect(link.ready(5));
    try std.testing.expect(!link.ready(995));
    for (0..32) |_| link.progress(true, 10);
    try std.testing.expect(!link.ready(9));
}
test "unstable validated progress immediately resumes a pending parity tail" {
    const std = @import("std");
    const Encoder = @import("../encoder.zig").Encoder;
    const policy = @import("../policy.zig");
    const Sent = struct {
        count: usize = 0,
        fn emit(context: ?*anyopaque, _: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.count += 1;
        }
    };
    var sent: Sent = .{};
    var encoder = try Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &sent, .send = Sent.emit });
    defer encoder.deinit();
    encoder.acknowledge(8);
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .push, .sequence = 8, .window = 256 }).encode(&bytes);
    try encoder.push(&bytes, 0);
    try encoder.updateSpaced(5, 20);
    encoder.acknowledgeLink(8, false, 6);
    try std.testing.expectEqual(@as(u32, 6), encoder.check(6).?);
    try std.testing.expectEqual(@as(u8, 0), policy.state(encoder.frame).link.clean);
    try encoder.updateSpaced(6, 20);
    try std.testing.expectEqual(@as(usize, 3), sent.count);
    try std.testing.expect(encoder.check(6) == null);
}
test "failed FEC output clears qualification while preserving selected recovery output" {
    const std = @import("std");
    const Encoder = @import("../encoder.zig").Encoder;
    const policy = @import("../policy.zig");
    const Sent = struct {
        count: usize = 0,
        fn emit(context: ?*anyopaque, _: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.count += 1;
            if (self.count == 2) return error.SystemResources;
        }
    };
    var sent: Sent = .{};
    var encoder = try Encoder.init(std.testing.allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &sent, .send = Sent.emit });
    defer encoder.deinit();
    encoder.acknowledge(8);
    policy.state(encoder.frame).link = .{ .clean = 32 };
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .push, .sequence = 8, .window = 256 }).encode(&bytes);
    try encoder.push(&bytes, 0);
    try std.testing.expectError(error.SystemResources, encoder.updateSpaced(5, 20));
    try std.testing.expectEqual(@as(u8, 0), policy.state(encoder.frame).link.clean);
    encoder.acknowledgeLink(9, true, 6);
    try std.testing.expectEqual(@as(u32, 0), encoder.group);
    try encoder.updateSpaced(6, 20);
    try std.testing.expectEqual(@as(usize, 3), sent.count);
    try std.testing.expectEqual(@as(u32, 1), encoder.group);
}
