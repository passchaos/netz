//! Validated view of an authenticated compact standalone ACK record.
const std = @import("std");
const wire = @import("../wire.zig");

pub const window_size = 2;
pub const entry_size = 8;
pub const max_entries = 64;
pub const packed_capacity = window_size + max_entries * entry_size;
pub const expanded_capacity = max_entries * wire.overhead;

pub const Batch = struct {
    window: u16,
    entries: []const u8,

    pub fn read(bytes: []const u8, arq_capacity: usize) error{InvalidPacket}!Batch {
        if (bytes.len <= window_size or bytes.len > packed_capacity or
            (bytes.len - window_size) % entry_size != 0) return error.InvalidPacket;
        const entries = bytes[window_size..];
        if (entries.len / entry_size > arq_capacity / wire.overhead) return error.InvalidPacket;
        return .{ .window = std.mem.readInt(u16, bytes[0..2], .little), .entries = entries };
    }

    pub fn count(self: Batch) usize {
        return self.entries.len / entry_size;
    }

    pub fn sequence(self: Batch, index: usize) u32 {
        return std.mem.readInt(u32, self.entries[index * entry_size + 4 ..][0..4], .little);
    }

    pub fn header(self: Batch, index: usize, conv: u32) wire.Header {
        const sn = self.sequence(index);
        return .{
            .conv = conv,
            .command = .ack,
            .window = self.window,
            .timestamp = std.mem.readInt(u32, self.entries[index * entry_size ..][0..4], .little),
            .sequence = sn,
            .unacknowledged = sn +% 1,
        };
    }
};
