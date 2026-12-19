//! Portable facade for optional native UDP source control.
const std = @import("std");
const builtin = @import("builtin");
const Native = if (builtin.os.tag == .linux) @import("linux_source_socket.zig") else struct {};
pub fn receive(handle: std.Io.net.Socket.Handle, bytes: []u8, control: []u8) !?std.Io.net.IncomingMessage {
    if (comptime builtin.os.tag == .linux) return Native.receive(handle, bytes, control);
    return null;
}
pub fn send(handle: std.Io.net.Socket.Handle, to: std.Io.net.IpAddress, bytes: []const u8, control: []const u8) !bool {
    if (comptime builtin.os.tag == .linux) return Native.send(handle, to, bytes, control);
    return false;
}
test "wildcard UDP replies preserve actual IPv4 destination and IPv6 interface" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const info = @import("source_info.zig");
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const locals = [_]std.Io.net.IpAddress{ .{ .ip4 = .unspecified(0) }, .{ .ip6 = .unspecified(0) } };
    for (locals) |local| {
        const listener = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer listener.close(io);
        try info.enable(listener.handle, local);
        const bind: std.Io.net.IpAddress = switch (local) {
            .ip4 => .{ .ip4 = .loopback(0) },
            .ip6 => .{ .ip6 = .loopback(0) },
        };
        const client = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer client.close(io);
        const target: std.Io.net.IpAddress = switch (local) {
            .ip4 => .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = listener.address.getPort() } },
            .ip6 => .{ .ip6 = .loopback(listener.address.getPort()) },
        };
        try client.send(io, &target, "actual destination");
        var bytes: [64]u8 = undefined;
        var control: info.Control = .{};
        const received = (try receive(listener.handle, &bytes, &control.bytes)).?;
        const source = (try info.parse(received.control, listener.address.getPort())).?;
        try std.testing.expect(source.address.eql(&target));
        try std.testing.expect(try send(listener.handle, received.from, received.data, try control.encode(source)));
        const reply = try client.receive(io, &bytes);
        try std.testing.expect(reply.from.eql(&target));
        try std.testing.expectEqualStrings("actual destination", reply.data);
    }
}
