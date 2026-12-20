//! Standalone in-order ACK records share the receive-window field.
const std = @import("std");
const wire = @import("../wire.zig");

const window_size = 2;
const entry_size = 8;
const max_entries = 64;
pub const packed_capacity = window_size + max_entries * entry_size;
pub const expanded_capacity = max_entries * wire.overhead;

pub fn pack(raw: []const u8, out: *[packed_capacity]u8, conv: u32) ?[]const u8 {
    if (raw.len == 0 or raw.len > expanded_capacity or raw.len % wire.overhead != 0) return null;
    const window = std.mem.readInt(u16, raw[6..8], .little);
    std.mem.writeInt(u16, out[0..2], window, .little);
    var offset: usize = window_size;
    var cursor: usize = 0;
    while (cursor < raw.len) : (cursor += wire.overhead) {
        const segment = raw[cursor..][0..wire.overhead];
        const header = wire.Header.decode(segment) catch return null;
        if (header.command != .ack or header.conv != conv or header.length != 0 or
            header.fragment != 0 or header.window != window or header.unacknowledged != header.sequence +% 1)
            return null;
        @memcpy(out[offset..][0..entry_size], segment[8..16]);
        offset += entry_size;
    }
    return out[0..offset];
}

pub fn expand(bytes: []const u8, out: []u8, conv: u32) error{InvalidPacket}![]const u8 {
    if (bytes.len <= window_size or bytes.len > packed_capacity or
        (bytes.len - window_size) % entry_size != 0) return error.InvalidPacket;
    const count = (bytes.len - window_size) / entry_size;
    const length = count * wire.overhead;
    if (length > out.len) return error.InvalidPacket;
    const window = std.mem.readInt(u16, bytes[0..2], .little);
    for (0..count) |i| {
        const entry = bytes[window_size + i * entry_size ..][0..entry_size];
        const sequence = std.mem.readInt(u32, entry[4..8], .little);
        (wire.Header{
            .conv = conv,
            .command = .ack,
            .window = window,
            .timestamp = std.mem.readInt(u32, entry[0..4], .little),
            .sequence = sequence,
            .unacknowledged = sequence +% 1,
        }).encode(out[i * wire.overhead ..][0..wire.overhead]);
    }
    return out[0..length];
}

pub noinline fn send(peer: anytype, bytes: []const u8) !void {
    var encoded: [packed_capacity]u8 = undefined;
    if (pack(bytes, &encoded, peer.session.conv)) |compact| {
        return peer.sendDirect(.compact_ack, compact);
    }
    return peer.send(.data, bytes);
}

test {
    _ = @import("compact_ack_test.zig");
}
