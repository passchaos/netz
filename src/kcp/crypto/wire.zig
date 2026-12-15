//! Authenticated routing metadata for native KCP UDP transport packets.
const std = @import("std");
pub const size = 28;
pub const tag_size = 16;
pub const overhead = size + tag_size;
pub const Kind = enum(u8) { data = 1, ping = 2, close = 3, close_ack = 4, connect_ack = 5, oob = 6, data_fec = 7, pong = 8 };
pub const Header = struct {
    kind: Kind,
    connection_id: u64,
    epoch: u32,
    packet_number: u64,
    seen_epoch: u32,
    pub fn encode(self: Header, bytes: *[size]u8) void {
        bytes[0..3].* = .{ 'N', 'K', 1 };
        bytes[3] = @intFromEnum(self.kind);
        std.mem.writeInt(u64, bytes[4..12], self.connection_id, .little);
        std.mem.writeInt(u32, bytes[12..16], self.epoch, .little);
        std.mem.writeInt(u64, bytes[16..24], self.packet_number, .little);
        std.mem.writeInt(u32, bytes[24..28], self.seen_epoch, .little);
    }
    pub fn decode(bytes: []const u8) !Header {
        if (bytes.len < overhead) return error.TruncatedPacket;
        if (!std.mem.eql(u8, bytes[0..3], &.{ 'N', 'K', 1 })) return error.InvalidPacket;
        return .{ .kind = switch (bytes[3]) {
            1 => .data,
            2 => .ping,
            3 => .close,
            4 => .close_ack,
            5 => .connect_ack,
            6 => .oob,
            7 => .data_fec,
            8 => .pong,
            else => return error.InvalidPacket,
        }, .connection_id = std.mem.readInt(u64, bytes[4..12], .little), .epoch = std.mem.readInt(u32, bytes[12..16], .little), .packet_number = std.mem.readInt(u64, bytes[16..24], .little), .seen_epoch = std.mem.readInt(u32, bytes[24..28], .little) };
    }
    pub fn nonce(self: Header) [12]u8 {
        var bytes: [12]u8 = undefined;
        std.mem.writeInt(u32, bytes[0..4], self.epoch, .little);
        std.mem.writeInt(u64, bytes[4..12], self.packet_number, .little);
        return bytes;
    }
};
