//! Authenticated RTT spaces extra parity within the local retention budget.
const fec = @import("../../fec/mod.zig");
const Session = @import("../../session.zig").Session;
const wire = @import("../../wire.zig");
const policy = @import("../../fec/policy.zig");
const parity = @import("../../fec/parity/mod.zig");

fn delay(rtt: u32, variance: u32, retained_ms: u32, age_ms: u32) u32 {
    return @min(rtt +| variance *| 2, (retained_ms -| age_ms) / 2);
}
/// Low scheduling variance is stable; larger variance stays eligible only
/// when the RTT margin plus one group age still fits receiver retention.
pub fn stable(session: *const Session, encoder: *const fec.Encoder, decoder: ?*const fec.Decoder) bool {
    if (!session.rtt_sampled) return false;
    if (session.rtt_variance <= encoder.config.max_group_age_ms) return true;
    const target = decoder orelse return false;
    const margin = session.smoothed_rtt +| session.rtt_variance *| 2;
    return margin +| encoder.config.max_group_age_ms <= target.config.max_age_ms;
}
/// Bursty links still batch groups under the retention deadline; adaptive
/// qualification remains disabled there, so deferred multi-gap groups close
/// with full configured parity instead of per-group prompt amplification.
fn deferPartial(encoder: *fec.Encoder, session: *const Session, decoder: *const fec.Decoder, state: *align(1) policy.State, now_ms: u32) !bool {
    if (encoder.count == 0 or encoder.parity_ready or encoder.count >= encoder.config.data_shards) {
        state.defer_at = null;
        return false;
    }
    if (!state.partial.enabled or state.link.clean < 2 or state.partial.clean < 2 or !stable(session, encoder, decoder)) {
        state.defer_at = null;
        return false;
    }
    const first = encoder.first_at orelse return false;
    const age = wire.diff(now_ms, first);
    if (age < 0) return false;
    if (age < encoder.config.max_group_age_ms) return true;
    const retention = decoder.config.max_age_ms;
    const margin = session.smoothed_rtt +| session.rtt_variance *| 2;
    const safety = margin +| encoder.config.max_group_age_ms;
    const batch_age = if (retention > safety) retention - safety else encoder.config.max_group_age_ms;
    const batch_deadline = first +% batch_age;
    const ack_age = margin +| encoder.config.max_group_age_ms;
    const ack_deadline = state.last_push_at +% ack_age;
    if (state.defer_at == null) {
        if (wire.diff(now_ms, batch_deadline) >= 0) {
            try encoder.update(now_ms);
            return true;
        }
        if (state.acknowledged.delivered()) {
            state.defer_at = batch_deadline;
            return true;
        }
        const deadline = @min(ack_deadline, batch_deadline);
        if (wire.diff(now_ms, deadline) >= 0) {
            try encoder.update(now_ms);
            return true;
        }
        state.defer_at = deadline;
        return true;
    }
    const at = state.defer_at.?;
    if (wire.diff(now_ms, at) < 0) return true;
    state.defer_at = null;
    if (wire.diff(now_ms, batch_deadline) >= 0) {
        try encoder.update(now_ms);
        return true;
    }
    if (state.acknowledged.delivered()) {
        state.defer_at = batch_deadline;
        return true;
    }
    if (wire.diff(now_ms, ack_deadline) >= 0) {
        try encoder.update(now_ms);
        return true;
    }
    state.defer_at = @min(ack_deadline, batch_deadline);
    return true;
}
pub fn update(encoder: *fec.Encoder, session: *const Session, decoder: *const fec.Decoder, now_ms: u32) !void {
    const state = policy.state(encoder.frame);
    if (state.link.transmissions(session.stats.timeout_retransmits +| session.stats.fast_retransmits)) {
        state.tail_at = null;
        state.defer_at = null;
        state.feedback.invalidate();
    }
    if (encoder.count == 0) return;
    if (!session.rtt_sampled) return encoder.update(now_ms);
    if (!stable(session, encoder, decoder)) {
        state.link.clear();
        state.tail_at = null;
        state.defer_at = null;
        return encoder.update(now_ms);
    }
    if (try deferPartial(encoder, session, decoder, state, now_ms)) return;
    if (parity.partialEligible(encoder, state, now_ms)) return encoder.update(now_ms);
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
