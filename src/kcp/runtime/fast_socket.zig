//! Native nonblocking dispatch, with standard I/O fallback on other platforms.
const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;
const Native = if (builtin.os.tag == .linux) @import("linux_socket.zig") else struct {};
pub fn send(handle: net.Socket.Handle, address: net.IpAddress, bytes: []const u8) !bool {
    if (comptime builtin.os.tag == .linux) return Native.send(handle, address, bytes);
    return false;
}
pub fn receive(handle: net.Socket.Handle, buffer: []u8) !?net.IncomingMessage {
    if (comptime builtin.os.tag == .linux) return Native.receive(handle, buffer);
    return null;
}
test "nonblocking UDP preserves source truncation and empty datagrams on IPv4 and IPv6" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addresses = [_]net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } };
    for (addresses) |address| {
        const listener = try address.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer listener.close(io);
        const client = try address.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer client.close(io);
        var buffer: [8]u8 = undefined;
        try std.testing.expectEqual(@as(?net.IncomingMessage, null), try receive(listener.handle, &buffer));
        try std.testing.expect(try send(client.handle, listener.address, "truncated payload"));
        const packet = (try receive(listener.handle, &buffer)).?;
        try std.testing.expect(packet.flags.trunc);
        try std.testing.expect(packet.from.eql(&client.address));
        try std.testing.expectEqualStrings("truncate", packet.data);
        try std.testing.expect(try send(client.handle, listener.address, ""));
        const empty = (try receive(listener.handle, &buffer)).?;
        try std.testing.expect(!empty.flags.trunc and empty.data.len == 0);
        try std.testing.expect(empty.from.eql(&client.address));
    }
}
