//! Authenticated in-band capability exchange for compact packet headers.
const std = @import("std");
pub const marker = [8]u8{ 'N', 'K', 'C', 'A', 'P', 0, 2, 0 };
pub fn isMarker(bytes: []const u8) bool {
    return std.mem.eql(u8, bytes, &marker);
}
