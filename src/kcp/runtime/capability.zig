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

const ack_offer = "NKACK\x00\x01\x01";
const ack_reply = "NKACK\x00\x01\x02";

/// A separate authenticated pong lets older peers confirm the original
/// marker and ignore this extension without waiting for another round trip.
pub fn offerCompactAck(peer: anytype) void {
    if (peer.ackFeatures().compact_ack_offered) return;
    peer.send(.pong, ack_offer) catch return;
    peer.ackFeatures().compact_ack_offered = true;
}

pub fn handleCompactAck(peer: anytype, bytes: []const u8) bool {
    if (peer.server) {
        if (!std.mem.eql(u8, bytes, ack_reply)) return false;
        if (peer.ackFeatures().compact_ack_offered) peer.ackFeatures().compact_ack_tx = true;
        return true;
    }
    if (!std.mem.eql(u8, bytes, ack_offer)) return false;
    if (!peer.ackFeatures().compact_ack_tx) {
        peer.ackFeatures().compact_ack_tx = true;
        peer.send(.pong, ack_reply) catch {};
    }
    return true;
}
