//! Explicit native pacing configuration and inherited-state fixture checks.
const std = @import("std");
const runtime = @import("netz").kcp.runtime;
pub const Config = runtime.Pacing;
pub fn read(environment: anytype) !Config {
    var config: Config = .{};
    if (environment.get("NETZ_KCP_PACING")) |value| config.enabled = try std.fmt.parseInt(u1, value, 10) != 0;
    if (environment.get("NETZ_KCP_PACING_RATE")) |value| config.max_bytes_per_second = try std.fmt.parseInt(u64, value, 10);
    return config;
}
pub fn verify(connection: *runtime.Connection, expected: Config) !void {
    var guard = connection.owner.lock();
    defer guard.unlock();
    const peer = try connection.owner.peerInstance(connection.id, connection.instance);
    if ((peer.pacer != null) != expected.enabled) return error.PacingPolicyMismatch;
    if (peer.pacer) |state| if (!std.meta.eql(state.config, expected)) return error.PacingPolicyMismatch;
}
pub fn report(config: Config, count: usize) void {
    std.debug.print("{{\"pacing\":{{\"enabled\":{s},\"max_bytes_per_second\":{d},\"burst_packets\":{d},\"queue_packets\":{d},\"max_queue_delay_ms\":{d},\"verified_connections\":{d}}}}}\n", .{ if (config.enabled) "true" else "false", config.max_bytes_per_second, config.burst_packets, config.queue_packets, config.max_queue_delay_ms, count });
}
pub fn failure(connection: *runtime.Connection, operation: []const u8, err: anyerror) void {
    var guard = connection.owner.lock();
    defer guard.unlock();
    const peer = connection.owner.peerInstance(connection.id, connection.instance) catch return;
    const state = peer.pacer orelse return;
    std.debug.print("{{\"pacing_failure\":{{\"operation\":\"{s}\",\"error\":\"{s}\",\"current_ms\":{d},\"cwnd\":{d},\"send_una\":{d},\"send_next\":{d},\"receive_next\":{d},\"pending\":{d},\"rtt_ms\":{d},\"rto_ms\":{d},\"queued\":{d},\"blocked_ns\":{d},\"plan_rate\":{d},\"plan_at_ns\":{d},\"actual_at_ns\":{d},\"plan_credit_bytes\":{d},\"actual_credit_bytes\":{d},\"sent\":{d},\"charged_bytes\":{d},\"retransmits\":{d}}}}}\n", .{
        operation,                                @errorName(err),        peer.session.current,      peer.session.cwnd,
        peer.session.send_una,                    peer.session.send_next, peer.session.receive_next, peer.session.pendingSend(),
        peer.session.smoothed_rtt,                peer.session.rx_rto,    state.count,               state.blocked_ns,
        state.plan.config.bytes_per_second,       state.plan.last_ns,     state.actual.last_ns,      state.plan.credits / std.time.ns_per_s,
        state.actual.credits / std.time.ns_per_s, state.sent,             state.charged_bytes,       peer.session.stats.timeout_retransmits + peer.session.stats.fast_retransmits,
    });
    if (peer.session.send_buffer.items.len > 0) {
        const first = peer.session.send_buffer.items[0];
        std.debug.print("{{\"pacing_first_segment\":{{\"sequence\":{d},\"transmissions\":{d},\"timestamp\":{d},\"resend_at\":{d}}}}}\n", .{ first.sequence, first.transmissions, first.timestamp, first.resend_at });
    }
}
