//! Temporary fixed-binary counters for the shared FEC diagnosis.
const std = @import("std");
const arq_wire = @import("../../wire.zig");
const fec = @import("../../fec/mod.zig");
const policy = @import("../../fec/policy.zig");
const names = [_][]const u8{
    "arq_records",             "fec_records",              "pure_push",           "mixed_push_ack",         "control_only",       "other_records",
    "fec_payload_bytes",       "stable_records",           "link_ready_records",  "feedback_ready_records", "active_known",       "active_unknown",
    "systematic_packets",      "systematic_bytes",         "parity_packets",      "parity_bytes",           "rtt_unsampled",      "rtt_at_most_group_age",
    "variance_over_group_age", "records_with_retransmits", "smoothed_rtt_sum_ms", "rtt_variance_sum_ms",    "clean_progress_sum", "records_with_receiver_gap",
};
var counters: [names.len]std.atomic.Value(u64) = @splat(.init(0));
fn add(index: usize, value: u64) void {
    _ = counters[index].fetchAdd(value, .monotonic);
}
pub fn arq(peer: anytype, bytes: []const u8, protected: bool) void {
    add(0, 1);
    if (!protected) return;
    add(1, 1);
    add(6, bytes.len);
    var push: usize = 0;
    var ack: usize = 0;
    var other: usize = 0;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const h = arq_wire.Header.decode(bytes[offset..]) catch return;
        if (h.length > bytes.len - offset - arq_wire.overhead) return;
        switch (h.command) {
            .push => push += 1,
            .ack => ack += 1,
            else => other += 1,
        }
        offset += arq_wire.overhead + h.length;
    }
    add(if (push == 0) 4 else if (other != 0) 5 else if (ack != 0) 3 else 2, 1);
    const encoder = &peer.encoder.?;
    const state = policy.state(encoder.frame);
    const now_ms: u32 = @truncate(peer.owner.operation_now_ms);
    if (!peer.session.rtt_sampled) add(16, 1);
    if (peer.session.smoothed_rtt <= encoder.config.max_group_age_ms) add(17, 1);
    if (peer.session.rtt_variance > encoder.config.max_group_age_ms) add(18, 1);
    if (peer.session.stats.timeout_retransmits +| peer.session.stats.fast_retransmits != 0) add(19, 1);
    add(20, peer.session.smoothed_rtt);
    add(21, peer.session.rtt_variance);
    add(22, state.link.clean);
    if (state.feedback.maximum_gap >= 2) add(23, 1);
    if (peer.session.rtt_sampled and peer.session.rtt_variance <= encoder.config.max_group_age_ms and
        peer.session.smoothed_rtt > encoder.config.max_group_age_ms) add(7, 1);
    const age = arq_wire.diff(now_ms, state.link.last_ack_at);
    if (state.link.clean == 32 and age >= 0 and age <= 1000) add(8, 1);
    if (state.feedback.ready(peer.session.send_una, now_ms)) add(9, 1);
}
pub fn after(peer: anytype) void {
    const encoder = &peer.encoder.?;
    if (encoder.count > 0) add(if (policy.state(encoder.frame).acknowledged.known) 10 else 11, 1);
}
pub fn emitted(bytes: []const u8) void {
    const h = fec.packet.Header.decode(bytes) catch return;
    if (h.index < h.data) {
        add(12, 1);
        add(13, bytes.len);
    } else {
        add(14, 1);
        add(15, bytes.len);
    }
}
pub fn report() void {
    std.debug.print("{{\"fec_diagnostic\":{{", .{});
    for (names, 0..) |name, i| std.debug.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", name, counters[i].load(.monotonic) });
    std.debug.print("}}}}\n", .{});
}
