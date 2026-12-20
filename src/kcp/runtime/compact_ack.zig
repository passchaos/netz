//! Standalone in-order ACK records share the receive-window field.
const std = @import("std");
const wire = @import("../wire.zig");
const encoding = @import("../receive/compact_acks.zig");
pub const packed_capacity = encoding.packed_capacity;

pub fn pack(raw: []const u8, out: *[packed_capacity]u8, conv: u32) ?[]const u8 {
    if (raw.len == 0 or raw.len > encoding.expanded_capacity or raw.len % wire.overhead != 0) return null;
    const window = std.mem.readInt(u16, raw[6..8], .little);
    std.mem.writeInt(u16, out[0..2], window, .little);
    var offset: usize = encoding.window_size;
    var cursor: usize = 0;
    while (cursor < raw.len) : (cursor += wire.overhead) {
        const segment = raw[cursor..][0..wire.overhead];
        const header = wire.Header.decode(segment) catch return null;
        if (header.command != .ack or header.conv != conv or header.length != 0 or
            header.fragment != 0 or header.window != window or header.unacknowledged != header.sequence +% 1)
            return null;
        @memcpy(out[offset..][0..encoding.entry_size], segment[8..16]);
        offset += encoding.entry_size;
    }
    return out[0..offset];
}

pub noinline fn trySend(peer: anytype, bytes: []const u8) !bool {
    var encoded: [packed_capacity]u8 = undefined;
    const compact = pack(bytes, &encoded, peer.session.conv) orelse return false;
    try peer.sendDirect(.compact_ack, compact);
    return true;
}

test {
    _ = @import("compact_ack_test.zig");
}
