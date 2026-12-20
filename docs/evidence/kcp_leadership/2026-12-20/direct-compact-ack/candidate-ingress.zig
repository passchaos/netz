const Session = @import("kcp/session.zig").Session;
const Batch = @import("kcp/receive/compact_acks.zig").Batch;

pub fn input(session: *Session, bytes: []const u8, now: u32) !u32 {
    const batch = try Batch.read(bytes, session.packet_buffer.len);
    return session.inputCompactAcksAt(batch, now, true);
}
