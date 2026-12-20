//! Authenticated routing metadata for native KCP UDP transport packets.
const std = @import("std");
pub const size = 28;
pub const compact_size = 17;
pub const tag_size = 16;
pub const overhead = size + tag_size;
pub const compact_overhead = compact_size + tag_size;
pub const connection_id_limit: u64 = @as(u64, 1) << 48;
pub const packet_limit: u64 = @as(u64, 1) << 48;
// Only compact-capable peers use a u16 seen epoch. Pre-compact peers interpret
// all 32 bits, so this declaration requires prior compact confirmation.
const mtu_capacity_flag: u32 = 0x4d54 << 16;
pub const Kind = enum(u8) { data = 1, ping = 2, close = 3, close_ack = 4, connect_ack = 5, oob = 6, data_fec = 7, pong = 8, compact_ack = 9 };
pub inline fn sizeFor(compact: bool) usize {
    return if (compact) compact_size else size;
}
pub inline fn overheadFor(compact: bool) usize {
    return if (compact) compact_overhead else overhead;
}
pub inline fn overheadOf(bytes: []const u8) ?usize {
    if (bytes.len == 0) return null;
    return if ((bytes[0] & 0xb0) == 0x20) compact_overhead else overhead;
}
inline fn kindFromByte(byte: u8) !Kind {
    return switch (byte) {
        1 => .data,
        2 => .ping,
        3 => .close,
        4 => .close_ack,
        5 => .connect_ack,
        6 => .oob,
        7 => .data_fec,
        8 => .pong,
        9 => .compact_ack,
        else => error.InvalidPacket,
    };
}
pub const Header = struct {
    kind: Kind,
    connection_id: u64,
    epoch: u16,
    packet_number: u64,
    seen_epoch: u16,
    compact: bool = false,
    mtu_capacity: bool = false,
    pub fn encode(self: Header, bytes: []u8) void {
        bytes[0..3].* = .{ 'N', 'K', 1 };
        bytes[3] = @intFromEnum(self.kind);
        std.mem.writeInt(u64, bytes[4..12], self.connection_id, .little);
        std.mem.writeInt(u32, bytes[12..16], @as(u32, self.epoch), .little);
        std.mem.writeInt(u64, bytes[16..24], self.packet_number, .little);
        std.mem.writeInt(u32, bytes[24..28], @as(u32, self.seen_epoch) | (if (self.mtu_capacity) mtu_capacity_flag else 0), .little);
    }
    pub fn encodeCompact(self: Header, bytes: []u8) void {
        bytes[0] = 0x20 | @intFromEnum(self.kind) | (if (self.mtu_capacity) @as(u8, 0x40) else 0);
        const low = (self.connection_id & 0xffffffffffff) | (@as(u64, self.epoch) << 48);
        std.mem.writeInt(u64, bytes[1..9], low, .little);
        const high = (self.packet_number & 0xffffffffffff) | (@as(u64, self.seen_epoch) << 48);
        std.mem.writeInt(u64, bytes[9..17], high, .little);
    }
    pub fn decode(bytes: []const u8) !Header {
        if (bytes.len == 0) return error.TruncatedPacket;
        if ((bytes[0] & 0xb0) == 0x20) {
            if (bytes.len < compact_overhead) return error.TruncatedPacket;
            const low = std.mem.readInt(u64, bytes[1..9], .little);
            const high = std.mem.readInt(u64, bytes[9..17], .little);
            return .{ .kind = try kindFromByte(bytes[0] & 0x0f), .connection_id = low & 0xffffffffffff, .epoch = @truncate(low >> 48), .packet_number = high & 0xffffffffffff, .seen_epoch = @truncate(high >> 48), .compact = true, .mtu_capacity = bytes[0] & 0x40 != 0 };
        }
        if (bytes.len < overhead) return error.TruncatedPacket;
        if (!std.mem.eql(u8, bytes[0..3], &.{ 'N', 'K', 1 })) return error.InvalidPacket;
        const seen = std.mem.readInt(u32, bytes[24..28], .little);
        return .{ .kind = try kindFromByte(bytes[3]), .connection_id = std.mem.readInt(u64, bytes[4..12], .little), .epoch = @truncate(std.mem.readInt(u32, bytes[12..16], .little)), .packet_number = std.mem.readInt(u64, bytes[16..24], .little), .seen_epoch = @truncate(seen), .mtu_capacity = seen & 0xffff0000 == mtu_capacity_flag };
    }
    pub fn nonce(self: Header) [12]u8 {
        var bytes: [12]u8 = undefined;
        std.mem.writeInt(u32, bytes[0..4], @as(u32, self.epoch), .little);
        std.mem.writeInt(u64, bytes[4..12], self.packet_number, .little);
        return bytes;
    }
};
