//! Copied UDP destination/interface metadata, independent of receive buffers.
const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;
pub const Info = struct {
    address: net.IpAddress,
    interface: u32,
    pub fn eql(self: Info, other: Info) bool {
        return self.address.eql(&other.address);
    }
};
const Header = if (builtin.os.tag == .linux) std.os.linux.cmsghdr else extern struct { len: usize, level: i32, type: i32 };
const Pkt4 = extern struct { interface: i32, source: u32, destination: u32 };
const Pkt6 = extern struct { destination: [16]u8, interface: u32 };
const alignment = @sizeOf(usize);
const data_offset = std.mem.alignForward(usize, @sizeOf(Header), alignment);
pub const Control = struct {
    bytes: [64]u8 align(8) = @splat(0),
    pub fn encode(self: *Control, info: Info) ![]const u8 {
        if (comptime builtin.os.tag != .linux) return error.OptionUnsupported;
        @memset(&self.bytes, 0);
        const payload_len: usize = switch (info.address) {
            .ip4 => @sizeOf(Pkt4),
            .ip6 => @sizeOf(Pkt6),
        };
        const header: Header = .{ .len = data_offset + payload_len, .level = switch (info.address) {
            .ip4 => 0,
            .ip6 => 41,
        }, .type = switch (info.address) {
            .ip4 => 8,
            .ip6 => 50,
        } };
        @memcpy(self.bytes[0..@sizeOf(Header)], std.mem.asBytes(&header));
        switch (info.address) {
            .ip4 => |ip| {
                if (info.interface > std.math.maxInt(i32)) return error.InvalidSource;
                const value: Pkt4 = .{ .interface = @intCast(info.interface), .source = @bitCast(ip.bytes), .destination = 0 };
                @memcpy(self.bytes[data_offset..][0..@sizeOf(Pkt4)], std.mem.asBytes(&value));
            },
            .ip6 => |ip| {
                const value: Pkt6 = .{ .destination = ip.bytes, .interface = info.interface };
                @memcpy(self.bytes[data_offset..][0..@sizeOf(Pkt6)], std.mem.asBytes(&value));
            },
        }
        return self.bytes[0..std.mem.alignForward(usize, header.len, alignment)];
    }
};
pub fn parse(control: []const u8, port: u16) !?Info {
    if (comptime builtin.os.tag != .linux) return null;
    var offset: usize = 0;
    var result: ?Info = null;
    while (offset <= control.len and @sizeOf(Header) <= control.len - offset) {
        const header = std.mem.bytesToValue(Header, control[offset..][0..@sizeOf(Header)]);
        if (header.len < data_offset or header.len > control.len - offset) return error.InvalidControl;
        const bytes = control[offset + data_offset .. offset + header.len];
        if (header.level == 0 and header.type == 8) {
            if (bytes.len < @sizeOf(Pkt4)) return error.InvalidControl;
            const value = std.mem.bytesToValue(Pkt4, bytes[0..@sizeOf(Pkt4)]);
            if (value.interface < 0) return error.InvalidControl;
            result = .{ .address = .{ .ip4 = .{ .bytes = @bitCast(value.destination), .port = port } }, .interface = @intCast(value.interface) };
        } else if (header.level == 41 and header.type == 50) {
            if (bytes.len < @sizeOf(Pkt6)) return error.InvalidControl;
            const value = std.mem.bytesToValue(Pkt6, bytes[0..@sizeOf(Pkt6)]);
            const link_local = value.destination[0] == 0xfe and value.destination[1] & 0xc0 == 0x80;
            result = .{ .address = .{ .ip6 = .{ .bytes = value.destination, .port = port, .interface = .{ .index = if (link_local) value.interface else 0 } } }, .interface = value.interface };
        }
        offset += std.mem.alignForward(usize, header.len, alignment);
    }
    return result;
}
pub fn unspecified(address: net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
        .ip6 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
    };
}
pub fn enable(handle: net.Socket.Handle, address: net.IpAddress) !void {
    if (comptime builtin.os.tag != .linux) return error.OptionUnsupported;
    const yes: i32 = 1;
    try std.posix.setsockopt(handle, switch (address) {
        .ip4 => 0,
        .ip6 => 41,
    }, switch (address) {
        .ip4 => 8,
        .ip6 => 49,
    }, std.mem.asBytes(&yes));
}
test "packet info validates native lengths and copies IPv4 and IPv6 scopes" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var bytes: [64]u8 = @splat(0);
    const h: Header = .{ .len = data_offset + @sizeOf(Pkt4), .level = 0, .type = 8 };
    @memcpy(bytes[0..@sizeOf(Header)], std.mem.asBytes(&h));
    const v: Pkt4 = .{ .interface = 1, .source = 0, .destination = @bitCast([_]u8{ 127, 0, 0, 2 }) };
    @memcpy(bytes[data_offset..][0..@sizeOf(Pkt4)], std.mem.asBytes(&v));
    const info = (try parse(bytes[0..std.mem.alignForward(usize, h.len, alignment)], 12345)).?;
    try std.testing.expectEqualDeep([_]u8{ 127, 0, 0, 2 }, info.address.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 12345), info.address.ip4.port);
    var encoded: Control = .{};
    _ = try encoded.encode(info);
    const bad: Header = .{ .len = std.math.maxInt(usize), .level = 0, .type = 8 };
    @memcpy(bytes[0..@sizeOf(Header)], std.mem.asBytes(&bad));
    try std.testing.expectError(error.InvalidControl, parse(&bytes, 12345));
}

test "IPv6 packet info distinguishes link local scope from global interface" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var bytes: [64]u8 = @splat(0);
    const header: Header = .{ .len = data_offset + @sizeOf(Pkt6), .level = 41, .type = 50 };
    @memcpy(bytes[0..@sizeOf(Header)], std.mem.asBytes(&header));
    var address: [16]u8 = @splat(0);
    address[0] = 0xfe;
    address[1] = 0x80;
    address[15] = 1;
    var value: Pkt6 = .{ .destination = address, .interface = 17 };
    @memcpy(bytes[data_offset..][0..@sizeOf(Pkt6)], std.mem.asBytes(&value));
    const scoped = (try parse(bytes[0..std.mem.alignForward(usize, header.len, alignment)], 12345)).?;
    try std.testing.expectEqual(@as(u32, 17), scoped.address.ip6.interface.index);
    value.destination[0] = 0x20;
    value.destination[1] = 1;
    @memcpy(bytes[data_offset..][0..@sizeOf(Pkt6)], std.mem.asBytes(&value));
    const global = (try parse(bytes[0..std.mem.alignForward(usize, header.len, alignment)], 12345)).?;
    try std.testing.expectEqual(@as(u32, 0), global.address.ip6.interface.index);
    try std.testing.expectEqual(@as(u32, 17), global.interface);
}

pub fn cookieSecret(base: [32]u8, info: Info) [32]u8 {
    var hash = std.crypto.auth.hmac.sha2.HmacSha256.init(&base);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hash));
    hash.update("netz kcp local address cookie v1");
    var port: [2]u8 = undefined;
    switch (info.address) {
        .ip4 => |ip| {
            hash.update(&.{4});
            hash.update(&ip.bytes);
            std.mem.writeInt(u16, &port, ip.port, .big);
        },
        .ip6 => |ip| {
            hash.update(&.{6});
            hash.update(&ip.bytes);
            var scope: [4]u8 = undefined;
            std.mem.writeInt(u32, &scope, ip.interface.index, .big);
            hash.update(&scope);
            std.mem.writeInt(u16, &port, ip.port, .big);
        },
    }
    hash.update(&port);
    var secret: [32]u8 = undefined;
    hash.final(&secret);
    return secret;
}
