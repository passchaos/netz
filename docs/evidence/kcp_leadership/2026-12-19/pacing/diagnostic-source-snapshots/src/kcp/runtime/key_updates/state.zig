//! One lazily owned confirmation ciphertext; retransmission never encrypts twice.
const wire = @import("../../crypto/wire.zig");
pub const State = struct {
    packet: [wire.overhead]u8 = @splat(0),
    reply_packet: [wire.overhead]u8 = @splat(0),
    packet_len: usize = 0,
    reply_len: usize = 0,
    epoch: u16 = 0,
    reply_epoch: u16 = 0,
    last_sent_ms: u64 = 0,
    armed: bool = false,
    sent: bool = false,
};
pub const interval_ms: u64 = 100;
