//! Authenticated ARQ validation precedes delivery proof and link qualification.
pub fn input(peer: anytype, bytes: []const u8) !void {
    const now_ms: u32 = @truncate(peer.owner.operation_now_ms);
    try peer.session.inputAt(bytes, now_ms);
    if (peer.encoder) |*encoder| {
        const steady = peer.session.rtt_sampled and
            peer.session.rtt_variance <= encoder.config.max_group_age_ms and
            peer.session.smoothed_rtt > encoder.config.max_group_age_ms;
        encoder.acknowledgeLink(peer.session.send_una, steady, now_ms);
    }
}
