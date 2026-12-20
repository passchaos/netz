//! Authenticated ARQ validation precedes delivery proof and link qualification.
const protection_parity = @import("parity.zig");
pub fn input(peer: anytype, bytes: []const u8) !void {
    return inputMode(peer, bytes, false);
}
pub fn inputMode(peer: anytype, bytes: []const u8, defer_acks: bool) !void {
    const now_ms: u32 = @truncate(peer.owner.operation_now_ms);
    var events: u32 = 1;
    if (defer_acks) {
        events = peer.session.inputDeferredAtWithProgress(bytes, now_ms) catch |err| blk: {
            // Paced output can defer after the whole ARQ input was accepted.
            // Its cumulative delivery proof must still reach the FEC encoder.
            if (err != error.PacingDeferred or peer.pacer == null) return err;
            break :blk 1;
        };
    } else {
        peer.session.inputAt(bytes, now_ms) catch |err| {
            if (err != error.PacingDeferred or peer.pacer == null) return err;
        };
    }
    if (peer.encoder) |*encoder| {
        const decoder = if (peer.decoder) |*d| d else null;
        const steady = protection_parity.stable(&peer.session, encoder, decoder);
        if (defer_acks)
            encoder.acknowledgeLinkProgress(peer.session.send_una, steady, now_ms, events)
        else
            encoder.acknowledgeLink(peer.session.send_una, steady, now_ms);
    }
}
