//! Native systematic FEC frame; authenticated transport protects its metadata.
const std = @import("std");
pub const header_size = 9;
pub const length_size = 2;
pub const overhead = header_size + length_size;
pub const Header = struct {
    group: u32,
    index: u8,
    data: u8,
    parity: u8,
    /// Data packets use zero until a parity packet seals the group's real count.
    real_data: u8 = 0,
    pub fn encode(self: Header, out: *[header_size]u8) void {
        std.mem.writeInt(u32, out[0..4], self.group, .little);
        out[4..9].* = .{ self.index, self.data, self.parity, self.real_data, 1 };
    }
    pub fn decode(bytes: []const u8) !Header {
        if (bytes.len < overhead) return error.TruncatedFecPacket;
        const h: Header = .{ .group = std.mem.readInt(u32, bytes[0..4], .little), .index = bytes[4], .data = bytes[5], .parity = bytes[6], .real_data = bytes[7] };
        if (bytes[8] != 1 or h.data == 0 or h.parity == 0 or @as(u16, h.data) + h.parity > 256 or h.index >= @as(u16, h.data) + h.parity) return error.InvalidFecPacket;
        if ((h.index < h.data and h.real_data != 0) or (h.index >= h.data and (h.real_data == 0 or h.real_data > h.data))) return error.InvalidFecPacket;
        return h;
    }
};
pub fn dataPayload(shard: []const u8) ![]const u8 {
    if (shard.len < length_size) return error.InvalidFecPacket;
    const length = std.mem.readInt(u16, shard[0..2], .little);
    if (length < 3 or length > shard.len) return error.InvalidFecPacket;
    return shard[2..length];
}
pub fn diff(a: u32, b: u32) i32 {
    return @bitCast(a -% b);
}
