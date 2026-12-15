//! Nonblocking Linux UDP I/O. The wrapper checks native provider ownership.
const std = @import("std");
const net = std.Io.net;
const Address = extern union { any: std.posix.sockaddr, ip4: std.posix.sockaddr.in, ip6: std.posix.sockaddr.in6 };
fn pack(address: net.IpAddress) Address {
    return switch (address) {
        .ip4 => |ip| .{ .ip4 = .{ .family = std.posix.AF.INET, .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) } },
        .ip6 => |ip| .{ .ip6 = .{ .family = std.posix.AF.INET6, .port = std.mem.nativeToBig(u16, ip.port), .flowinfo = ip.flow, .addr = ip.bytes, .scope_id = ip.interface.index } },
    };
}
pub fn send(handle: net.Socket.Handle, to: net.IpAddress, bytes: []const u8) !bool {
    var address = pack(to);
    const len: std.posix.socklen_t = switch (to) {
        .ip4 => @sizeOf(std.posix.sockaddr.in),
        .ip6 => @sizeOf(std.posix.sockaddr.in6),
    };
    const rc = std.os.linux.sendto(handle, bytes.ptr, bytes.len, std.posix.MSG.DONTWAIT | std.posix.MSG.NOSIGNAL, &address.any, len);
    const n = switch (std.os.linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return false,
        else => |err| return mapError(err),
    };
    if (n != bytes.len) return error.MessageOversize;
    return true;
}
pub fn receive(handle: net.Socket.Handle, buffer: []u8) !?net.IncomingMessage {
    var address: Address = undefined;
    var len: std.posix.socklen_t = @sizeOf(Address);
    const rc = std.os.linux.recvfrom(handle, buffer.ptr, buffer.len, std.posix.MSG.DONTWAIT | std.posix.MSG.TRUNC, &address.any, &len);
    const n = switch (std.os.linux.errno(rc)) {
        .SUCCESS => rc,
        .AGAIN, .INTR => return null,
        else => |err| return mapError(err),
    };
    const from: net.IpAddress = switch (address.any.family) {
        std.posix.AF.INET => .{ .ip4 = .{ .bytes = @bitCast(address.ip4.addr), .port = std.mem.bigToNative(u16, address.ip4.port) } },
        std.posix.AF.INET6 => .{ .ip6 = .{ .bytes = address.ip6.addr, .port = std.mem.bigToNative(u16, address.ip6.port), .flow = address.ip6.flowinfo, .interface = .{ .index = address.ip6.scope_id } } },
        else => return error.AddressFamilyUnsupported,
    };
    return .{ .from = from, .data = buffer[0..@min(n, buffer.len)], .control = &.{}, .flags = .{ .eor = false, .trunc = n > buffer.len, .ctrunc = false, .oob = false, .errqueue = false } };
}
fn mapError(err: std.os.linux.E) net.Socket.SendError {
    return switch (err) {
        .ACCES, .PERM => error.AccessDenied,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .HOSTUNREACH => error.HostUnreachable,
        .MSGSIZE => error.MessageOversize,
        .NETDOWN => error.NetworkDown,
        .NETUNREACH => error.NetworkUnreachable,
        .NOBUFS, .NOMEM => error.SystemResources,
        .NOTCONN => error.SocketUnconnected,
        else => std.posix.unexpectedErrno(err),
    };
}
