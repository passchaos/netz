const Session = @import("kcp/session.zig").Session;
const codec = @import("kcp/runtime/compact_ack.zig");

pub fn input(session: *Session, bytes: []const u8, now: u32) !u32 {
    var raw: [codec.expanded_capacity]u8 = undefined;
    const packet = try codec.expand(bytes, raw[0..@min(raw.len, session.packet_buffer.len)], session.conv);
    return session.inputDeferredAtWithProgress(packet, now);
}
