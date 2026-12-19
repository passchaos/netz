//! Allocation-free Linux UDP scatter/gather with per-message reply sources.
const std = @import("std");
const linux = std.os.linux;
const address = @import("../linux_address.zig");
const errors = @import("../linux_error.zig");
const source = @import("../source_info.zig");
const types = @import("types.zig");
pub fn receive(fd: std.Io.net.Socket.Handle, buffers: []const []u8, out: []std.Io.net.IncomingMessage, controls: ?[][64]u8) !usize {
    std.debug.assert(buffers.len > 0 and buffers.len <= types.max_batch and out.len >= buffers.len);
    var addresses: [types.max_batch]address.Address = undefined;
    var vectors: [types.max_batch]std.posix.iovec = undefined;
    var messages: [types.max_batch]linux.mmsghdr = undefined;
    for (buffers, 0..) |buffer, i| {
        vectors[i] = .{ .base = buffer.ptr, .len = buffer.len };
        messages[i] = .{ .hdr = .{ .name = &addresses[i].any, .namelen = @sizeOf(address.Address), .iov = @ptrCast(&vectors[i]), .iovlen = 1, .control = if (controls) |c| &c[i] else null, .controllen = if (controls != null) 64 else 0, .flags = 0 }, .len = 0 };
    }
    const rc = linux.recvmmsg(fd, &messages, @intCast(buffers.len), linux.MSG.DONTWAIT | linux.MSG.TRUNC, null);
    const count = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return 0,
        else => |err| return errors.mapError(err),
    };
    for (messages[0..count], 0..) |message, i| out[i] = .{ .from = try address.unpack(addresses[i]), .data = buffers[i][0..@min(message.len, buffers[i].len)], .control = if (controls) |c| c[i][0..@min(message.hdr.controllen, 64)] else &.{}, .flags = .{ .eor = message.hdr.flags & linux.MSG.EOR != 0, .trunc = message.len > buffers[i].len or message.hdr.flags & linux.MSG.TRUNC != 0, .ctrunc = message.hdr.flags & linux.MSG.CTRUNC != 0, .oob = message.hdr.flags & linux.MSG.OOB != 0, .errqueue = message.hdr.flags & linux.MSG.ERRQUEUE != 0 } };
    return count;
}
pub fn send(fd: std.Io.net.Socket.Handle, packets: []const types.Outgoing) !usize {
    std.debug.assert(packets.len > 0 and packets.len <= types.max_batch);
    var targets: [types.max_batch]address.Address = undefined;
    var controls: [types.max_batch]source.Control = undefined;
    var vectors: [types.max_batch]std.posix.iovec = undefined;
    var messages: [types.max_batch]linux.mmsghdr = undefined;
    for (packets, 0..) |packet, i| {
        vectors[i] = .{ .base = @constCast(packet.bytes.ptr), .len = packet.bytes.len };
        targets[i] = address.pack(packet.address);
        const control: []const u8 = if (packet.source) |info| try controls[i].encode(info) else &.{};
        messages[i] = .{ .hdr = .{ .name = &targets[i].any, .namelen = address.length(packet.address), .iov = @ptrCast(&vectors[i]), .iovlen = 1, .control = if (control.len > 0) @constCast(control.ptr) else null, .controllen = control.len, .flags = 0 }, .len = 0 };
    }
    const rc = linux.sendmmsg(fd, &messages, @intCast(packets.len), linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
    const count = switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return 0,
        else => |err| return errors.mapError(err),
    };
    for (messages[0..count], 0..) |message, i| if (message.len != packets[i].bytes.len) return error.MessageOversize;
    return count;
}
