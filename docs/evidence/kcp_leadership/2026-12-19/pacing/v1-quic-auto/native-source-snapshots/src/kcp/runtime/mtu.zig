//! ARQ packing limits for authenticated legacy and negotiated compact records.
const crypto = @import("../crypto/mod.zig");
const fec = @import("../fec/mod.zig");
const Parameters = @import("../handshake/wire.zig").Parameters;

pub const Budget = struct { legacy: u16, capacity: u16 };
pub fn budget(local: Parameters, remote: Parameters) Budget {
    const mtu = @min(local.mtu, remote.mtu);
    const protection: u16 = if (local.fec_data > 0) fec.packet.overhead else 0;
    return .{ .legacy = mtu - crypto.wire.overhead - protection, .capacity = mtu - crypto.wire.compact_overhead - protection };
}
pub fn promote(peer: anytype, receive_capacity: bool) !void {
    // Capability is established once per instance; later records must not
    // replace an explicit packing limit chosen after negotiation.
    if (peer.keys.capacity_tx) return;
    if (!peer.keys.usesCompactHeader()) return;
    // Compact format alone does not prove a legacy peer's FEC decoder limit.
    if (peer.local.fec_data > 0 and !receive_capacity) return;
    const capacity = budget(peer.local, peer.remote).capacity;
    if (peer.session.config.mtu < capacity) try peer.session.setMtuWithinCapacity(capacity);
    if (peer.local.fec_data > 0) peer.keys.capacity_tx = true;
}

// Runtime contexts start at packet zero and permit at most 2^20 fresh records
// per u16 key epoch. Key exhaustion precedes the 2^48 compact counter boundary;
// cached confirmation retries reuse ciphertext without advancing the counter.
// High IDs or pre-seeded high counters retain the legacy packing budget.

test {
    _ = @import("mtu_test.zig");
}
