//! Real wire interoperation against pinned official C ikcp, in both directions.
const std = @import("std");
const kcp = @import("netz").kcp;
const a = std.testing.allocator;
extern fn netz_ikcp_create(u32, c_int, c_int, *const fn (?*anyopaque, [*]const u8, usize) callconv(.c) c_int, ?*anyopaque) ?*anyopaque;
extern fn netz_ikcp_destroy(*anyopaque) void;
extern fn netz_ikcp_send(*anyopaque, [*]const u8, c_int) c_int;
extern fn netz_ikcp_input(*anyopaque, [*]const u8, c_long) c_int;
extern fn netz_ikcp_recv(*anyopaque, [*]u8, c_int) c_int;
extern fn netz_ikcp_pending(*anyopaque) c_int;
extern fn netz_ikcp_update(*anyopaque, u32) void;
extern fn netz_ikcp_seed_sequence(*anyopaque, u32) void;
const Queue = struct {
    packets: std.ArrayList([]u8) = .empty,
    fn emit(ctx: ?*anyopaque, data: []const u8) !void {
        const q: *Queue = @ptrCast(@alignCast(ctx.?));
        const copy = try a.dupe(u8, data);
        errdefer a.free(copy);
        try q.packets.append(a, copy);
    }
    fn emitC(ctx: ?*anyopaque, data: [*]const u8, len: usize) callconv(.c) c_int {
        emit(ctx, data[0..len]) catch @panic("reference output allocation failed");
        return 0;
    }
    fn deinit(q: *Queue) void {
        for (q.packets.items) |p| a.free(p);
        q.packets.deinit(a);
    }
};
fn expectedByte(offset: usize, length: usize) u8 {
    const index = offset % length;
    if (index < 8) return @truncate(@as(u64, @intCast(offset / length)) >> @as(u6, @intCast(index * 8)));
    return @truncate(index * 17);
}
fn run(fast: bool, stream: bool, early_retransmit: bool, sequence: u32) !void {
    var to_c: Queue = .{};
    defer to_c.deinit();
    var to_zig: Queue = .{};
    defer to_zig.deinit();
    var native = try kcp.Session.init(a, 123, .{ .mtu = 200, .interval_ms = if (fast) 10 else 100, .nodelay = if (fast) 1 else 0, .fast_resend = if (fast) 2 else 0, .congestion_control = !fast, .stream = stream, .ack_flush_threshold = if (fast) 1 else 0, .early_retransmit = early_retransmit }, .{ .context = &to_c, .send = Queue.emit });
    defer native.deinit();
    const ref = netz_ikcp_create(123, @intFromBool(fast), @intFromBool(stream), Queue.emitC, &to_zig) orelse return error.OutOfMemory;
    defer netz_ikcp_destroy(ref);
    native.send_una = sequence;
    native.send_next = sequence;
    native.receive_next = sequence;
    netz_ikcp_seed_sequence(ref, sequence);
    var payload: [1997]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i * 17);
    const messages = 24;
    for (0..messages) |message| {
        std.mem.writeInt(u64, payload[0..8], @intCast(message), .little);
        try native.send(&payload);
        try std.testing.expectEqual(@as(c_int, payload.len), netz_ikcp_send(ref, &payload, payload.len));
    }
    var received_c: usize = 0;
    var received_zig: usize = 0;
    var out: [2200]u8 = undefined;
    const initial_clock: u32 = std.math.maxInt(u32) - 1;
    for (0..30000) |tick| {
        const now = initial_clock +% @as(u32, @intCast(tick * 10));
        try native.update(now);
        netz_ikcp_update(ref, now);
        while (to_c.packets.pop()) |p| {
            defer a.free(p);
            if (tick % 17 == 2) continue;
            try std.testing.expectEqual(@as(c_int, 0), netz_ikcp_input(ref, p.ptr, @intCast(p.len)));
            if (tick % 5 == 1) try std.testing.expectEqual(@as(c_int, 0), netz_ikcp_input(ref, p.ptr, @intCast(p.len)));
        }
        while (to_zig.packets.pop()) |p| {
            defer a.free(p);
            if (tick % 19 == 3) continue;
            try native.input(p);
            if (tick % 7 == 1) try native.input(p);
        }
        while (true) {
            const n = netz_ikcp_recv(ref, &out, out.len);
            if (n < 0) break;
            if (!stream) try std.testing.expectEqual(@as(c_int, payload.len), n);
            for (out[0..@intCast(n)]) |b| {
                try std.testing.expectEqual(expectedByte(received_c, payload.len), b);
                received_c += 1;
            }
        }
        while (native.peekSize() != null) {
            const n = try native.recv(&out);
            if (!stream) try std.testing.expectEqual(payload.len, n);
            for (out[0..n]) |b| {
                try std.testing.expectEqual(expectedByte(received_zig, payload.len), b);
                received_zig += 1;
            }
        }
        if (received_c == payload.len * messages and received_zig == payload.len * messages and native.pendingSend() == 0 and netz_ikcp_pending(ref) == 0) break;
    }
    try std.testing.expectEqual(payload.len * messages, received_c);
    try std.testing.expectEqual(payload.len * messages, received_zig);
    try std.testing.expectEqual(@as(usize, 0), native.pendingSend());
    try std.testing.expectEqual(@as(c_int, 0), netz_ikcp_pending(ref));
    try std.testing.expect(native.current < initial_clock);
    if (sequence != 0) {
        try std.testing.expect(native.send_next < sequence);
        try std.testing.expect(native.receive_next < sequence);
    }
}
fn runPolicies(fast: bool, stream: bool) !void {
    for ([_]bool{ false, true }) |early| {
        for ([_]u32{ 0, std.math.maxInt(u32) - 100 }) |sequence| try run(fast, stream, early, sequence);
    }
}
test "official ikcp standard message bidirectional loss reorder duplicate wrap" {
    try runPolicies(false, false);
}
test "official ikcp fast message bidirectional loss reorder duplicate wrap" {
    try runPolicies(true, false);
}
test "official ikcp standard stream bidirectional loss reorder duplicate wrap" {
    try runPolicies(false, true);
}
test "official ikcp fast stream bidirectional loss reorder duplicate wrap" {
    try runPolicies(true, true);
}
