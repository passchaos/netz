//! Authenticated in-band capability exchange for compact packet headers.
const std = @import("std");
pub const marker = [8]u8{ 'N', 'K', 'C', 'A', 'P', 0, 2, 0 };
pub fn isMarker(bytes: []const u8) bool {
    return std.mem.eql(u8, bytes, &marker);
}
pub fn send(peer: anytype, kind: @import("../crypto/wire.zig").Kind) !void {
    // A pre-compact decoder treats all 32 seen-epoch bits as a key epoch.
    // Initial connect_ack must therefore retain the original header values.
    if (peer.local.fec_data == 0 or !peer.keys.compact_tx) return peer.send(kind, &marker);
    if (peer.datagrams == null) {
        const packet = try peer.keys.sealMtuCapability(peer.out, kind, &marker);
        return peer.owner.sendFrom(peer.address, packet, peer.local_source);
    }
    return @import("key_updates/mod.zig").sendMtuCapability(peer, kind, &marker);
}
