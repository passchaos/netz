//! Authenticated RTT spaces extra parity within the local retention budget.
const fec = @import("../../fec/mod.zig");
const Session = @import("../../session.zig").Session;
const wire = @import("../../wire.zig");
const policy = @import("../../fec/policy.zig");
const parity = @import("../../fec/parity/mod.zig");

fn delay(rtt: u32, variance: u32, retained_ms: u32, age_ms: u32) u32 {
    return @min(rtt +| variance *| 2, (retained_ms -| age_ms) / 2);
}
pub fn update(encoder: *fec.Encoder, session: *const Session, decoder: *const fec.Decoder, now_ms: u32) !void {
    const state = policy.state(encoder.frame);
    if (state.link.transmissions(session.stats.timeout_retransmits +| session.stats.fast_retransmits)) {
        state.tail_at = null;
        state.feedback.invalidate();
    }
    if (encoder.count == 0) return;
    if (!session.rtt_sampled) return encoder.update(now_ms);
    if (session.rtt_variance > encoder.config.max_group_age_ms) {
        state.link.clear();
        state.tail_at = null;
        return encoder.update(now_ms);
    }
    if (state.feedback.remote_gap == 0 and parity.partialEligible(encoder, state, now_ms)) return encoder.update(now_ms);
    if (!state.link.ready(now_ms) or !state.feedback.ready(session.send_una, now_ms)) return encoder.update(now_ms);
    const age = wire.diff(now_ms, encoder.first_at.?);
    const spacing = if (age >= 0) delay(session.smoothed_rtt, session.rtt_variance, decoder.config.max_age_ms, @intCast(age)) else 0;
    return encoder.updateSpaced(now_ms, spacing);
}
test "extra parity spacing remains bounded under RTT overflow and exhausted retention" {
    const std = @import("std");
    try std.testing.expectEqual(@as(u32, 30), delay(20, 5, 100, 5));
    try std.testing.expectEqual(@as(u32, 47), delay(std.math.maxInt(u32), std.math.maxInt(u32), 100, 5));
    try std.testing.expectEqual(@as(u32, 0), delay(20, 5, 5, 5));
    try std.testing.expectEqual(@as(u32, 0), delay(20, 5, 5, 6));
}
