//! Independent Linux UDP batch prototype for IPv4/IPv6 and truncation.
const std = @import("std");
const linux = std.os.linux;
const net = std.Io.net;
const address = @import("linux_address");
const errors = @import("linux_error");
pub const capacity = 32;
pub fn receive(fd: net.Socket.Handle, buffers: []const []u8, out: []net.IncomingMessage) !usize {
    std.debug.assert(buffers.len > 0 and buffers.len <= capacity and out.len >= buffers.len);
    var addresses: [capacity]address.Address = undefined;
    var vectors: [capacity]std.posix.iovec = undefined;
    var messages: [capacity]linux.mmsghdr = undefined;
    for (buffers, 0..) |buffer, i| {
        vectors[i] = .{ .base = buffer.ptr, .len = buffer.len };
        messages[i] = .{ .hdr = .{ .name = &addresses[i].any, .namelen = @sizeOf(address.Address), .iov = @ptrCast(&vectors[i]), .iovlen = 1, .control = null, .controllen = 0, .flags = 0 }, .len = 0 };
    }
    const rc = linux.recvmmsg(fd, &messages, @intCast(buffers.len), linux.MSG.DONTWAIT | linux.MSG.TRUNC, null);
    const count = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return 0,
        else => |err| return errors.mapError(err),
    };
    for (messages[0..count], 0..) |message, i| out[i] = .{ .from = try address.unpack(addresses[i]), .data = buffers[i][0..@min(message.len, buffers[i].len)], .control = &.{}, .flags = .{ .eor = message.hdr.flags & linux.MSG.EOR != 0, .trunc = message.len > buffers[i].len or message.hdr.flags & linux.MSG.TRUNC != 0, .ctrunc = message.hdr.flags & linux.MSG.CTRUNC != 0, .oob = message.hdr.flags & linux.MSG.OOB != 0, .errqueue = message.hdr.flags & linux.MSG.ERRQUEUE != 0 } };
    return count;
}
pub fn send(fd: net.Socket.Handle, to: net.IpAddress, bytes: []const []const u8) !usize {
    std.debug.assert(bytes.len > 0 and bytes.len <= capacity);
    var target = address.pack(to);
    var vectors: [capacity]std.posix.iovec = undefined;
    var messages: [capacity]linux.mmsghdr = undefined;
    for (bytes, 0..) |packet, i| {
        vectors[i] = .{ .base = @constCast(packet.ptr), .len = packet.len };
        messages[i] = .{ .hdr = .{ .name = &target.any, .namelen = address.length(to), .iov = @ptrCast(&vectors[i]), .iovlen = 1, .control = null, .controllen = 0, .flags = 0 }, .len = 0 };
    }
    const rc = linux.sendmmsg(fd, &messages, @intCast(bytes.len), linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
    const count = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return 0,
        else => |err| return errors.mapError(err),
    };
    for (messages[0..count], 0..) |message, i| if (message.len != bytes[i].len) return error.MessageOversize;
    return count;
}
test "batch UDP preserves IPv4 IPv6 empty packets truncation and ready order" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } }) |local| {
        const receiver = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer receiver.close(io);
        const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer sender.close(io);
        const packets: []const []const u8 = &.{ "one", "", "too long for slot", "end" };
        try std.testing.expectEqual(packets.len, try send(sender.handle, receiver.address, packets));
        var storage: [4][4]u8 = undefined;
        var buffers: [4][]u8 = undefined;
        for (&buffers, 0..) |*buffer, i| buffer.* = &storage[i];
        var out: [4]net.IncomingMessage = undefined;
        try std.testing.expectEqual(packets.len, try receive(receiver.handle, &buffers, &out));
        try std.testing.expectEqualStrings("one", out[0].data);
        try std.testing.expectEqual(@as(usize, 0), out[1].data.len);
        try std.testing.expectEqualStrings("too ", out[2].data);
        try std.testing.expect(out[2].flags.trunc);
        try std.testing.expectEqualStrings("end", out[3].data);
        for (out) |packet| try std.testing.expect(packet.from.eql(&sender.address));
        try std.testing.expectEqual(@as(usize, 0), try receive(receiver.handle, &buffers, &out));
    }
}
