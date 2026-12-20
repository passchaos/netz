const std = @import("std");
const Session = @import("kcp/session.zig").Session;
const ingress = @import("ingress.zig");

fn discard(_: ?*anyopaque, _: []const u8) !void {}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const count = try std.fmt.parseInt(u32, args[1], 10);
    const repeats = try std.fmt.parseInt(u32, args[2], 10);
    if (count == 0 or count > 32) return error.BadArgument;
    var session = try Session.init(std.heap.page_allocator, 42, .{}, .{ .send = discard });
    defer session.deinit();
    session.cwnd = count;
    session.increment = @as(u64, count) * session.mss();
    for (0..count) |_| try session.send("transmitted");
    try session.update(10);
    var packet: [2 + 32 * 8]u8 = @splat(0);
    std.mem.writeInt(u16, packet[0..2], 128, .little);
    for (0..count) |i| {
        const entry = packet[2 + 8 * i ..][0..8];
        std.mem.writeInt(u32, entry[0..4], 10, .little);
        std.mem.writeInt(u32, entry[4..8], @intCast(i), .little);
    }
    const compact = packet[0 .. 2 + count * 8];
    if (try ingress.input(&session, compact, 30) != count) return error.NoInitialAdvance;
    for (0..repeats) |i| {
        if (try ingress.input(&session, compact, 31 +% @as(u32, @intCast(i))) != 0) return error.DuplicateAdvanced;
        std.mem.doNotOptimizeAway(&session);
    }
    if (session.send_una != count or session.pendingSend() != 0 or session.smoothed_rtt != 20)
        return error.UnexpectedReceipt;
}
