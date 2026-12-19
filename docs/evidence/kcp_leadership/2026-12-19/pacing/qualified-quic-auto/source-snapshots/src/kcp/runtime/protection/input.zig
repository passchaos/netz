//! Authenticated ARQ validation precedes delivery proof and link qualification.
const protection_parity = @import("parity.zig");
pub fn input(peer: anytype, bytes: []const u8) !void {
    const now_ms: u32 = @truncate(peer.owner.operation_now_ms);
    peer.session.inputAt(bytes, now_ms) catch |err| {
        // Paced ACK output can defer after the whole ARQ input was accepted.
        // Its cumulative delivery proof must still reach the FEC encoder.
        if (err != error.PacingDeferred or peer.pacer == null) return err;
    };
    if (peer.encoder) |*encoder| {
        const decoder = if (peer.decoder) |*d| d else null;
        const steady = protection_parity.stable(&peer.session, encoder, decoder);
        encoder.acknowledgeLink(peer.session.send_una, steady, now_ms);
    }
}
