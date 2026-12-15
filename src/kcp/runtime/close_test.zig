const std = @import("std");
const net_runtime = @import("../../runtime.zig");
const runtime = @import("mod.zig");
const crypto = @import("../crypto/mod.zig");
const core = @import("../session.zig");
const wire = @import("../wire.zig");
const psk = [_]u8{0x42} ** 32;
const client_nonce = [_]u8{1} ** 32;
const server_nonce = [_]u8{2} ** 32;
const Capture = struct {
    packets: [7][1280]u8 = undefined,
    lengths: [7]usize = undefined,
    count: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) anyerror!void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        if (self.count == self.packets.len) return error.TooManyPackets;
        @memcpy(self.packets[self.count][0..bytes.len], bytes);
        self.lengths[self.count] = bytes.len;
        self.count += 1;
    }
};
test "graceful close repairs dropped terminal ACKs using cumulative window control" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = .{ .ack_threshold = 1, .ack_delay_ms = 0 } });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), psk, client_nonce, server_nonce, endpoint.impl.options.parameters, .{}, false);
    var receiver = try crypto.Context.init(psk, client_nonce, server_nonce, 42, .aes_256_gcm, .server, .{});
    defer receiver.deinit();
    var capture: Capture = .{};
    var sender = try core.Session.init(std.testing.allocator, 42, .{ .mtu = 1280 - 44, .stream = true, .congestion_control = false }, .{ .context = &capture, .send = Capture.send });
    defer sender.deinit();
    const payload: [7 * (1280 - 44 - wire.overhead)]u8 = @splat(1);
    try sender.send(&payload);
    try sender.update(100);
    try std.testing.expectEqual(@as(usize, 7), capture.count);
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    var idle: std.Io.Event = .unset;
    for (0..capture.count) |index| {
        try peer.session.inputAt(capture.packets[index][0..capture.lengths[index]], 100);
        const result = endpoint.impl.socket.receiveWake(endpoint.impl.rx, deadline, &idle);
        const opened = try receiver.open(endpoint.impl.plain, result.packet.?.data);
        try std.testing.expectEqual(wire.Command.ack, (try wire.Header.decode(opened.bytes)).command);
        // Deliberately do not deliver these ACKs to the sender.
    }
    try std.testing.expectEqual(@as(usize, 7), sender.pendingSend());
    try peer.closing(.graceful);
    const result = endpoint.impl.socket.receiveWake(endpoint.impl.rx, deadline, &idle);
    const opened = try receiver.open(endpoint.impl.plain, result.packet.?.data);
    const h = try wire.Header.decode(opened.bytes);
    try std.testing.expectEqual(wire.Command.window_tell, h.command);
    try std.testing.expectEqual(sender.send_next, h.unacknowledged);
    try sender.inputAt(opened.bytes, 101);
    try std.testing.expectEqual(@as(usize, 0), sender.pendingSend());
    // Advertised progress does not consume queued application bytes.
    try std.testing.expect(peer.session.peekSize() != null);
}
const FailedSend = struct {
    fn send(_: ?*anyopaque, _: std.Io.net.Socket.Handle, _: []std.Io.net.OutgoingMessage, _: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        return .{ error.SystemResources, 0 };
    }
};
test "close output failure retains closing state and rejects subsequent writes" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), psk, client_nonce, server_nonce, .{}, .{}, false);
    var table = io.vtable.*;
    table.netSend = FailedSend.send;
    endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    try std.testing.expectError(error.SystemResources, peer.closing(.graceful));
    try std.testing.expect(peer.local_closing);
    try std.testing.expectEqual(@import("types.zig").Status.closing, peer.status);
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    try std.testing.expectError(error.ConnectionClosed, conn.sendWithTimeout("late write", .fromSeconds(1)));
    try std.testing.expectEqual(@as(usize, 0), peer.session.pendingSend());
}
