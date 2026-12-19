//! Official KCP's 24-byte little-endian segment header.
const std = @import("std");
pub const overhead = 24;
pub const Command = enum(u8) { push = 81, ack = 82, window_ask = 83, window_tell = 84 };
pub const Error = error{ TruncatedPacket, InvalidCommand, InvalidLength, ConversationMismatch };
pub const Header = struct {
    conv: u32,
    command: Command,
    fragment: u8 = 0,
    window: u16 = 0,
    timestamp: u32 = 0,
    sequence: u32 = 0,
    unacknowledged: u32 = 0,
    length: u32 = 0,

    pub fn decode(bytes: []const u8) Error!Header {
        if (bytes.len < overhead) return error.TruncatedPacket;
        return .{
            .conv = std.mem.readInt(u32, bytes[0..4], .little),
            .command = switch (bytes[4]) {
                81 => .push,
                82 => .ack,
                83 => .window_ask,
                84 => .window_tell,
                else => return error.InvalidCommand,
            },
            .fragment = bytes[5],
            .window = std.mem.readInt(u16, bytes[6..8], .little),
            .timestamp = std.mem.readInt(u32, bytes[8..12], .little),
            .sequence = std.mem.readInt(u32, bytes[12..16], .little),
            .unacknowledged = std.mem.readInt(u32, bytes[16..20], .little),
            .length = std.mem.readInt(u32, bytes[20..24], .little),
        };
    }
    pub fn encode(self: Header, bytes: *[overhead]u8) void {
        std.mem.writeInt(u32, bytes[0..4], self.conv, .little);
        bytes[4] = @intFromEnum(self.command);
        bytes[5] = self.fragment;
        std.mem.writeInt(u16, bytes[6..8], self.window, .little);
        std.mem.writeInt(u32, bytes[8..12], self.timestamp, .little);
        std.mem.writeInt(u32, bytes[12..16], self.sequence, .little);
        std.mem.writeInt(u32, bytes[16..20], self.unacknowledged, .little);
        std.mem.writeInt(u32, bytes[20..24], self.length, .little);
    }
};
/// Serial number arithmetic also handles the millisecond clock's u32 wrap.
pub fn diff(a: u32, b: u32) i32 {
    return @bitCast(a -% b);
}

test "KCP header matches official little endian wire" {
    const h: Header = .{ .conv = 0x12345678, .command = .push, .fragment = 2, .window = 128, .timestamp = 0xabcdef01, .sequence = 4, .unacknowledged = 3, .length = 5 };
    var bytes: [overhead]u8 = undefined;
    h.encode(&bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0x78, 0x56, 0x34, 0x12, 81, 2, 128, 0, 1, 0xef, 0xcd, 0xab, 4, 0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0 }, &bytes);
    try std.testing.expectEqualDeep(h, try Header.decode(&bytes));
    try std.testing.expectEqual(@as(i32, 3), diff(1, 0xfffffffe));
}
