//! Receiver observations qualify the actual transmit direction before spacing.
const packet_wire = @import("../../../wire.zig");
const fec = @import("../../../fec/mod.zig");
const policy = @import("../../../fec/policy.zig");
const parity = @import("../../../fec/parity/mod.zig");
pub const wire = @import("wire.zig");

pub fn received(peer: anytype, number: u64) void {
    if (peer.encoder) |*encoder| policy.state(encoder.frame).feedback.receive(number);
}
fn canSend(peer: anytype, size: usize) bool {
    if (peer.keys.tx.epoch > peer.keys.confirmed_tx_epoch or peer.keys.needsUpdate(size)) return false;
    const reserve: u64 = if (peer.encoder) |*encoder| if (encoder.count == 0) 0 else if (encoder.parity_ready)
        @as(u64, policy.state(encoder.frame).parity_limit) -| @as(u64, encoder.parity_cursor)
    else
        encoder.config.parity_shards else 0;
    // Optional feedback cannot spend the pending parity or final key-reply slot.
    if (peer.keys.limits.packets -| peer.keys.epoch_packets <= reserve + 1) return false;
    const parity_bytes: u64 = if (peer.encoder) |*encoder| reserve * (@as(u64, encoder.max_length) + fec.packet.header_size) else 0;
    return size <= peer.keys.limits.plaintext_bytes -| peer.keys.epoch_bytes -| parity_bytes;
}
test {
    _ = @import("test.zig");
}
pub fn query(peer: anytype, bytes: []const u8) bool {
    const message = wire.decode(bytes) orelse return false;
    const id = switch (message) {
        .query => |value| value,
        else => return false,
    };
    const encoder = if (peer.encoder) |*e| e else return false;
    const gap = policy.state(encoder.frame).feedback.query(id) orelse return true;
    const response = wire.report(id, gap);
    if (canSend(peer, response.len)) peer.send(.pong, &response) catch encoder.noteRecovery();
    return true;
}
pub fn report(peer: anytype, bytes: []const u8, now_ms: u32) void {
    const message = wire.decode(bytes) orelse return;
    const value = switch (message) {
        .report => |item| item,
        else => return,
    };
    const encoder = if (peer.encoder) |*e| e else return;
    const state = policy.state(encoder.frame);
    if (state.feedback.report(value.id, value.gap, now_ms)) {
        if (value.gap > 1) {
            state.partial.reset();
            state.defer_at = null;
        }
        if (state.feedback.remote_gap >= 2) encoder.noteRecovery();
    }
}
pub fn tick(peer: anytype, now_ms: u32) void {
    const encoder = if (peer.encoder) |*e| e else return;
    const state = policy.state(encoder.frame);
    if (peer.status != .active) {
        state.feedback.pending = false;
        return;
    }
    // Query only groups whose first recovery wave leaves redundant parity, or
    // partial groups whose clean-link ratio reduction needs a fresh report.
    const rtt = peer.session.smoothed_rtt > 0 or peer.session.rtt_variance > 0;
    const spacing = rtt and parity.hasRedundantParity(encoder) and
        peer.session.rtt_variance <= encoder.config.max_group_age_ms and state.link.ready(now_ms);
    const partial = peer.session.rtt_sampled and parity.partialReduction(encoder) and state.partial.qualified(now_ms);
    const needs_report = (spacing and !state.feedback.ready(peer.session.send_una, now_ms)) or
        (partial and !state.feedback.partialReady(peer.session.send_una, now_ms));
    if (!state.feedback.pending and (spacing or partial) and needs_report and
        peer.session.rtt_sampled and
        state.acknowledged.known and state.acknowledged.end != null and
        state.acknowledged.prefix != null and !state.acknowledged.delivered() and
        state.feedback.allowed(now_ms) and canSend(peer, 13))
        state.feedback.start(peer.session.send_una, now_ms);
    const id = state.feedback.attempt(now_ms, peer.session.rx_rto) orelse return;
    const request = wire.query(id);
    if (canSend(peer, request.len)) peer.send(.ping, &request) catch encoder.noteRecovery();
}
pub fn next(peer: anytype, now_ms: u64) ?u64 {
    if (peer.status != .active) return null;
    const encoder = if (peer.encoder) |*e| e else return null;
    const state = policy.state(encoder.frame);
    if (!state.feedback.pending) return null;
    const gap = packet_wire.diff(state.feedback.next_at, @truncate(now_ms));
    return now_ms + @as(u64, @intCast(@max(0, gap)));
}
