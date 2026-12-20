//! Bounded confirmation probes for negotiated OOB sessions. Only the first
//! update allocates state; retries reuse identical authenticated ciphertext.
const Peer = @import("../peer.zig").Peer;
pub const State = @import("state.zig").State;
pub const interval_ms = @import("state.zig").interval_ms;
pub const send = @import("output.zig").send;
pub const sendMtuCapability = @import("output.zig").sendMtuCapability;

pub fn prepare(peer: *Peer, size: usize) !void {
    const q = if (peer.datagrams) |*q| q else return;
    if (!peer.keys.needsUpdate(size) and peer.keys.tx.epoch <= peer.keys.confirmed_tx_epoch and peer.keys.rx.epoch == 0) return;
    const reader = q.readerState();
    if (reader.key_probe == null) {
        const value = try q.allocator.create(State);
        value.* = .{};
        reader.key_probe = value;
    }
}
/// Keep one control record available until TX confirmation. Otherwise two
/// simultaneous unconfirmed updates could exhaust both pong budgets.
pub fn reserveReply(peer: *Peer, kind: @import("../../crypto/wire.zig").Kind) !void {
    if (kind != .oob and kind != .data and kind != .data_fec and kind != .compact_ack) return;
    if (peer.keys.tx.epoch > peer.keys.confirmed_tx_epoch and
        peer.keys.epoch_packets >= peer.keys.limits.packets -| 1) return error.KeyUpdatePending;
}
pub fn cachedReply(peer: *Peer) ?[]const u8 {
    const q = if (peer.datagrams) |*q| q else return null;
    const value = q.readerState().key_probe orelse return null;
    if (value.reply_epoch == 0 or value.reply_epoch != peer.keys.rx.epoch or value.reply_len == 0) return null;
    return value.reply_packet[0..value.reply_len];
}
pub fn rememberReply(peer: *Peer, packet: []const u8) void {
    if (peer.keys.rx.epoch == 0) return;
    const value = peer.datagrams.?.readerState().key_probe.?;
    if (packet.len > value.reply_packet.len) return;
    @memcpy(value.reply_packet[0..packet.len], packet);
    value.reply_len = packet.len;
    value.reply_epoch = peer.keys.rx.epoch;
}
pub fn arm(peer: *Peer) !void {
    const q = if (peer.datagrams) |*q| q else return;
    const value = q.readerState().key_probe orelse return;
    if (peer.keys.tx.epoch <= peer.keys.confirmed_tx_epoch) {
        value.armed = false;
        return;
    }
    if (value.armed and value.epoch == peer.keys.tx.epoch) return;
    const packet = try peer.keys.seal(&value.packet, .ping, &.{});
    value.packet_len = packet.len;
    value.epoch = peer.keys.tx.epoch;
    value.armed = true;
    value.sent = false;
    peer.reschedule(peer.owner.operation_now_ms);
    peer.owner.changedPeer(peer);
}
pub fn acknowledge(peer: *Peer) void {
    const q = if (peer.datagrams) |*q| q else return;
    const value = q.readerState().key_probe orelse return;
    if (peer.keys.confirmed_tx_epoch >= value.epoch) value.armed = false;
}
pub fn next(peer: *Peer, now: u64) ?u64 {
    const q = if (peer.datagrams) |*q| q else return null;
    const value = q.readerState().key_probe orelse return null;
    if (!value.armed or value.epoch != peer.keys.tx.epoch or peer.keys.confirmed_tx_epoch >= value.epoch) return null;
    return if (value.sent) value.last_sent_ms +| interval_ms else now;
}
pub fn tick(peer: *Peer, now: u64) !void {
    acknowledge(peer);
    const due = next(peer, now) orelse return;
    if (due > now) return;
    const value = peer.datagrams.?.readerState().key_probe.?;
    value.last_sent_ms = now;
    value.sent = true;
    defer peer.reschedule(now);
    try peer.owner.sendFrom(peer.address, value.packet[0..value.packet_len], peer.local_source);
}
pub fn replay(peer: *Peer, packet: []const u8) !bool {
    const q = if (peer.datagrams) |*q| q else return false;
    if (peer.status == .draining) return false;
    const now = peer.owner.operation_now_ms;
    const reader = q.readerState();
    if (reader.replied_to_probe and now -| reader.last_probe_reply_ms < interval_ms) return false;
    peer.keys.verifyReplayedPing(packet) catch return false;
    reader.replied_to_probe = true;
    reader.last_probe_reply_ms = now;
    if (cachedReply(peer)) |reply|
        try peer.owner.sendFrom(peer.address, reply, peer.local_source)
    else
        try peer.send(.pong, &.{});
    return true;
}

test {
    _ = @import("records_test.zig");
    _ = @import("confirmed_test.zig");
    _ = @import("test.zig");
    _ = @import("lifecycle_test.zig");
    _ = @import("duplex_test.zig");
}
