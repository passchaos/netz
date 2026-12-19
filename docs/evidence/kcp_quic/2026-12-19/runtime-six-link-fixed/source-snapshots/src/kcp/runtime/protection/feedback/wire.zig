//! Optional FEC feedback uses existing opaque authenticated ping/pong bodies.
const std = @import("std");
const magic = [_]u8{ 'N', 'Z', 'F', 'E', 'C', 0, 1, 0 };
pub const Message = union(enum) { query: u32, report: struct { id: u32, gap: u8 } };
pub fn query(id: u32) [13]u8 {
    var out: [13]u8 = undefined;
    out[0..8].* = magic;
    out[8] = 1;
    std.mem.writeInt(u32, out[9..13], id, .little);
    return out;
}
test "versioned feedback bodies preserve exact IDs and reject unknown shapes" {
    const q = query(0x12345678);
    try std.testing.expectEqualSlices(u8, &.{ 'N', 'Z', 'F', 'E', 'C', 0, 1, 0, 1, 0x78, 0x56, 0x34, 0x12 }, &q);
    try std.testing.expectEqual(@as(u32, 0x12345678), decode(&q).?.query);
    var r = report(7, 3);
    try std.testing.expectEqual(@as(u32, 7), decode(&r).?.report.id);
    try std.testing.expectEqual(@as(u8, 3), decode(&r).?.report.gap);
    try std.testing.expect(decode(q[0..12]) == null);
    r[8] = 1;
    try std.testing.expect(decode(&r) == null);
    r[6] = 2;
    try std.testing.expect(decode(&r) == null);
    try std.testing.expect(decode(&.{}) == null);
}
pub fn report(id: u32, gap: u8) [14]u8 {
    var out: [14]u8 = undefined;
    out[0..13].* = query(id);
    out[8] = 2;
    out[13] = gap;
    return out;
}
pub fn decode(bytes: []const u8) ?Message {
    if (bytes.len < 13 or !std.mem.eql(u8, bytes[0..8], &magic)) return null;
    const id = std.mem.readInt(u32, bytes[9..13], .little);
    return switch (bytes[8]) {
        1 => if (bytes.len == 13) .{ .query = id } else null,
        2 => if (bytes.len == 14) .{ .report = .{ .id = id, .gap = bytes[13] } } else null,
        else => null,
    };
}
