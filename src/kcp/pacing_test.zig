//! A deferred first packet does not become a transmission or consume ACKs.
const std = @import("std");
const Session = @import("session.zig").Session;
const Output = @import("session.zig").Output;
const wire = @import("wire.zig");
const Probe = struct {
    ready: bool = false,
    packets: usize = 0,
    fn allow(context: ?*anyopaque, _: usize, _: u32) bool {
        const self: *Probe = @ptrCast(@alignCast(context.?));
        return self.ready;
    }
    fn earliest(_: ?*anyopaque, now: u32) u32 {
        return now +% 5;
    }
    fn send(context: ?*anyopaque, _: []const u8) !void {
        const self: *Probe = @ptrCast(@alignCast(context.?));
        self.packets += 1;
    }
};
test "pacing admission leaves unsent data intact and timestamps the admitted flight" {
    var probe: Probe = .{};
    const hooks: Output.Pacing = .{ .allow = Probe.allow, .earliest = Probe.earliest };
    var session = try Session.init(std.testing.allocator, 7, .{ .mtu = 100, .stream = true, .nodelay = 1, .congestion_control = false }, .{ .context = &probe, .send = Probe.send, .pacing = &hooks });
    defer session.deinit();
    try session.send("held");
    try session.update(0);
    try std.testing.expectEqual(@as(usize, 0), probe.packets);
    try std.testing.expectEqual(@as(u32, 0), session.send_buffer.items[0].transmissions);
    probe.ready = true;
    try session.flush();
    try std.testing.expectEqual(@as(usize, 1), probe.packets);
    try std.testing.expectEqual(@as(u32, 5), session.send_buffer.items[0].timestamp);
    try std.testing.expectEqual(@as(u32, 205), session.send_buffer.items[0].resend_at);
}
test "pacing keeps ACK and receive-window output unpaced" {
    var probe: Probe = .{};
    const hooks: Output.Pacing = .{ .allow = Probe.allow, .earliest = Probe.earliest };
    var session = try Session.init(std.testing.allocator, 7, .{ .mtu = 100 }, .{ .context = &probe, .send = Probe.send, .pacing = &hooks });
    defer session.deinit();
    var bytes: [wire.overhead + 1]u8 = undefined;
    (wire.Header{ .conv = 7, .command = .push, .window = 128, .sequence = 0, .length = 1 }).encode(bytes[0..wire.overhead]);
    bytes[wire.overhead] = 17;
    try session.input(&bytes);
    try session.send("outbound");
    try session.update(0);
    try session.flush();
    try std.testing.expectEqual(@as(usize, 1), probe.packets);
    try std.testing.expectEqual(@as(usize, 0), session.acks.items.len);
    try std.testing.expectEqual(@as(u32, 0), session.send_buffer.items[0].transmissions);
}
