//! Linux packet-info receive and explicit reply-source send.
const std = @import("std");
const linux = std.os.linux;
const net = std.Io.net;
const address = @import("linux_address.zig");
pub fn receive(handle: net.Socket.Handle, buffer: []u8, control: []u8) !?net.IncomingMessage {
    var from: address.Address = undefined;
    var iovec: std.posix.iovec = .{ .base = buffer.ptr, .len = buffer.len };
    var msg: linux.msghdr = .{ .name = &from.any, .namelen = @sizeOf(address.Address), .iov = @ptrCast(&iovec), .iovlen = 1, .control = control.ptr, .controllen = control.len, .flags = 0 };
    const rc = linux.recvmsg(handle, &msg, linux.MSG.DONTWAIT | linux.MSG.TRUNC);
    const n = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return null,
        else => |err| return @import("linux_error.zig").mapError(err),
    };
    return .{ .from = try address.unpack(from), .data = buffer[0..@min(n, buffer.len)], .control = control[0..@min(msg.controllen, control.len)], .flags = .{ .eor = msg.flags & linux.MSG.EOR != 0, .trunc = n > buffer.len or msg.flags & linux.MSG.TRUNC != 0, .ctrunc = msg.flags & linux.MSG.CTRUNC != 0, .oob = msg.flags & linux.MSG.OOB != 0, .errqueue = msg.flags & linux.MSG.ERRQUEUE != 0 } };
}
pub fn send(handle: net.Socket.Handle, to: net.IpAddress, bytes: []const u8, control: []const u8) !bool {
    var target = address.pack(to);
    const iovec: std.posix.iovec_const = .{ .base = bytes.ptr, .len = bytes.len };
    const msg: linux.msghdr_const = .{ .name = &target.any, .namelen = address.length(to), .iov = @ptrCast(&iovec), .iovlen = 1, .control = control.ptr, .controllen = control.len, .flags = 0 };
    const rc = linux.sendmsg(handle, &msg, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
    const n = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return false,
        else => |err| return @import("linux_error.zig").mapError(err),
    };
    if (n != bytes.len) return error.MessageOversize;
    return true;
}
