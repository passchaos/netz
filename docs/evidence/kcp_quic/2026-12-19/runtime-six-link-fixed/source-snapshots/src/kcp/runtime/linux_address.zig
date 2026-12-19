//! Native sockaddr conversion shared by Linux UDP operations.
const std = @import("std");
const net = std.Io.net;
pub const Address = extern union { any: std.posix.sockaddr, ip4: std.posix.sockaddr.in, ip6: std.posix.sockaddr.in6 };
pub fn pack(address: net.IpAddress) Address {
    return switch (address) {
        .ip4 => |ip| .{ .ip4 = .{ .family = std.posix.AF.INET, .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) } },
        .ip6 => |ip| .{ .ip6 = .{ .family = std.posix.AF.INET6, .port = std.mem.nativeToBig(u16, ip.port), .flowinfo = ip.flow, .addr = ip.bytes, .scope_id = ip.interface.index } },
    };
}
pub fn length(address: net.IpAddress) std.posix.socklen_t {
    return switch (address) {
        .ip4 => @sizeOf(std.posix.sockaddr.in),
        .ip6 => @sizeOf(std.posix.sockaddr.in6),
    };
}
pub fn unpack(address: Address) !net.IpAddress {
    return switch (address.any.family) {
        std.posix.AF.INET => .{ .ip4 = .{ .bytes = @bitCast(address.ip4.addr), .port = std.mem.bigToNative(u16, address.ip4.port) } },
        std.posix.AF.INET6 => .{ .ip6 = .{ .bytes = address.ip6.addr, .port = std.mem.bigToNative(u16, address.ip6.port), .flow = address.ip6.flowinfo, .interface = .{ .index = address.ip6.scope_id } } },
        else => error.AddressFamilyUnsupported,
    };
}
