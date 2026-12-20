const std = @import("std");
const kcp = @import("kcp");

fn discard(_: ?*anyopaque, _: []const u8) !void {}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const repeats = try std.fmt.parseInt(u32, args[1], 10);
    var session = try kcp.Session.init(std.heap.page_allocator, 42, .{
        .send_window = 256,
        .congestion_control = false,
    }, .{ .send = discard });
    defer session.deinit();
    const payload = [_]u8{5} ** 1024;
    for (0..256) |_| try session.send(&payload);
    try session.update(0);
    var packet: [24]u8 = @splat(0);
    std.mem.writeInt(u32, packet[0..4], 42, .little);
    packet[4] = 82; // ACK
    std.mem.writeInt(u16, packet[6..8], 256, .little);
    std.mem.writeInt(u32, packet[16..20], 1, .little);
    try session.inputAt(&packet, 20);
    for (0..repeats) |i| {
        try session.inputAt(&packet, 21 +% @as(u32, @intCast(i)));
        std.mem.doNotOptimizeAway(&session);
    }
    if (session.send_una != 1 or session.pendingSend() != 255 or session.smoothed_rtt != 20)
        return error.UnexpectedAckState;
}
