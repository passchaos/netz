//! Borrowed UDP packets; queued ciphertext and source metadata have separate owners.
const std = @import("std");
pub const max_batch = 32;
pub const Source = @import("../source_info.zig").Info;
pub const Outgoing = struct { address: std.Io.net.IpAddress, bytes: []const u8, source: ?Source = null };
