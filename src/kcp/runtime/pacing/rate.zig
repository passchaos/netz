//! Derived wire rates with forward-only accounting at each rate change.
const std = @import("std");
const types = @import("../types.zig");

const rtt_floor_ns: u64 = 100 * std.time.ns_per_us;

const Inputs = struct { window: u32, data: u32, parity: u32, rtt_ns: u64, limit: u64, mtu: usize };

fn rateInputs(peer: anytype) Inputs {
    const window: u32 = if (peer.session.config.congestion_control) @max(1, peer.session.cwnd) else peer.session.config.send_window;
    const rtt_ns: u64 = if (!peer.session.rtt_sampled) 100 * std.time.ns_per_ms else if (peer.session.smoothed_rtt <= 1 or peer.session.minimum_rtt_ms == 0) rtt_floor_ns else @as(u64, peer.session.smoothed_rtt) * std.time.ns_per_ms;
    return .{ .window = window, .data = peer.local.fec_data, .parity = peer.local.fec_parity, .rtt_ns = rtt_ns, .limit = peer.owner.options.pacing.max_bytes_per_second, .mtu = peer.out.len };
}
fn computeRate(inputs: Inputs) u64 {
    const effective = if (inputs.data > 0 and inputs.parity > 0) (inputs.window * (inputs.data + inputs.parity) + inputs.data - 1) / inputs.data else inputs.window;
    const numerator = @as(u128, effective) * inputs.mtu * std.time.ns_per_s * 5;
    const denominator = @as(u128, inputs.rtt_ns) * 4;
    // Typical windows and RTTs fit native 64-bit division; keep the exact
    // 128-bit fallback for extreme configured limits.
    const derived: u64 = if (numerator <= std.math.maxInt(u64) and denominator <= std.math.maxInt(u64))
        @intCast(@as(u64, @intCast(numerator)) / @as(u64, @intCast(denominator)))
    else
        @intCast(@min(numerator / denominator, std.math.maxInt(u64)));
    return @max(1, if (inputs.limit == 0) derived else @min(derived, inputs.limit));
}
pub fn initial(peer: anytype) u64 {
    return computeRate(rateInputs(peer));
}
/// Recompute the derived rate only when its raw window/RTT/FEC/limit/MTU
/// inputs move; cached comparisons avoid the FEC parity division per packet.
pub fn refresh(peer: anytype, clock: ?u64) ?u64 {
    const state = peer.pacer.?;
    const inputs = rateInputs(peer);
    if (state.rate_cached and state.rate_window == inputs.window and state.rate_fec_data == inputs.data and
        state.rate_fec_parity == inputs.parity and state.rate_rtt_ns == inputs.rtt_ns and
        state.rate_limit == inputs.limit and state.rate_mtu == inputs.mtu) return clock;
    const value = computeRate(inputs);
    var sampled = clock;
    if (value != state.plan.config.bytes_per_second) {
        if (sampled == null and state.mirrored and state.plan.credits == state.plan.capacity) {
            // A full mirrored budget has no elapsed deficit to settle. Keep
            // the zero-clock admission path until its next actual packet.
            state.rate(value, state.plan.last_ns);
        } else {
            sampled = sampled orelse types.nowNs(peer.owner.io);
            state.rate(value, sampled.?);
        }
    }
    state.rate_window = inputs.window;
    state.rate_fec_data = inputs.data;
    state.rate_fec_parity = inputs.parity;
    state.rate_rtt_ns = inputs.rtt_ns;
    state.rate_limit = inputs.limit;
    state.rate_mtu = inputs.mtu;
    state.rate_cached = true;
    return sampled;
}
