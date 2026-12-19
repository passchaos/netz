//! Record output that needs key-update probes or current-epoch pong retention.
const Peer = @import("../peer.zig").Peer;
const crypto = @import("../../crypto/mod.zig");
const updates = @import("mod.zig");

pub noinline fn send(peer: *Peer, kind: crypto.wire.Kind, bytes: []const u8) !void {
    return sendRecord(peer, kind, bytes, false);
}
pub noinline fn sendMtuCapability(peer: *Peer, kind: crypto.wire.Kind, bytes: []const u8) !void {
    return sendRecord(peer, kind, bytes, true);
}
fn sendRecord(peer: *Peer, kind: crypto.wire.Kind, bytes: []const u8, comptime mtu_capacity: bool) !void {
    try updates.prepare(peer, bytes.len);
    try updates.reserveReply(peer, kind);
    const packet = (if (mtu_capacity) peer.keys.sealMtuCapability(peer.out, kind, bytes) else peer.keys.seal(peer.out, kind, bytes)) catch |err| {
        if (err == error.KeyUpdatePending and kind == .pong and bytes.len == 0) {
            if (updates.cachedReply(peer)) |reply| return peer.owner.sendFrom(peer.address, reply, peer.local_source);
        }
        return err;
    };
    if (kind == .pong and bytes.len == 0) updates.rememberReply(peer, packet);
    try updates.arm(peer);
    try peer.owner.sendFrom(peer.address, packet, peer.local_source);
    // Auxiliary failure retains its retry deadline after successful output.
    // Failing that record could encourage an application to send it again.
    updates.tick(peer, peer.owner.operation_now_ms) catch {};
}
