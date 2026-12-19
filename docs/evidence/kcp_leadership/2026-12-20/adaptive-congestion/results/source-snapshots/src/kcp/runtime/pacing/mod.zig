//! Per-peer paced admission and actual-send accounting without held-lock sleeps.
const std = @import("std");
const types = @import("../types.zig");
const crypto = @import("../../crypto/wire.zig");
pub const Config = @import("config.zig").Config;
pub const State = @import("state.zig").State;
pub const schedule = @import("scheduler.zig").schedule;

const rtt_floor_ns: u64 = 100 * std.time.ns_per_us;

const Inputs = struct { window: u32, rtt_ns: u64, limit: u64, mtu: usize };

fn rateInputs(peer: anytype) Inputs {
    const window: u32 = if (peer.session.config.congestion_control) @max(1, peer.session.cwnd) else peer.session.config.send_window;
    const data: u32 = peer.local.fec_data;
    const parity: u32 = peer.local.fec_parity;
    const effective = if (data > 0 and parity > 0) (window * (data + parity) + data - 1) / data else window;
    const rtt_ns: u64 = if (!peer.session.rtt_sampled) 100 * std.time.ns_per_ms else if (peer.session.smoothed_rtt <= 1 or peer.session.minimum_rtt_ms == 0) rtt_floor_ns else @as(u64, peer.session.smoothed_rtt) * std.time.ns_per_ms;
    return .{ .window = effective, .rtt_ns = rtt_ns, .limit = peer.owner.options.pacing.max_bytes_per_second, .mtu = peer.out.len };
}
fn computeRate(inputs: Inputs) u64 {
    const derived: u64 = @intCast(@min(@as(u128, inputs.window) * inputs.mtu * std.time.ns_per_s * 5 / (@as(u128, inputs.rtt_ns) * 4), std.math.maxInt(u64)));
    return @max(1, if (inputs.limit == 0) derived else @min(derived, inputs.limit));
}
fn rate(peer: anytype) u64 {
    return computeRate(rateInputs(peer));
}
/// Recompute the derived rate only when its window/RTT/limit/MTU inputs move.
fn refreshRate(peer: anytype) u64 {
    const state = peer.pacer.?;
    const inputs = rateInputs(peer);
    if (state.rate_cached and state.rate_window == inputs.window and state.rate_rtt_ns == inputs.rtt_ns and
        state.rate_limit == inputs.limit and state.rate_mtu == inputs.mtu) return state.plan.config.bytes_per_second;
    const value = computeRate(inputs);
    state.rate(value);
    state.rate_window = inputs.window;
    state.rate_rtt_ns = inputs.rtt_ns;
    state.rate_limit = inputs.limit;
    state.rate_mtu = inputs.mtu;
    state.rate_cached = true;
    return value;
}
pub fn init(peer: anytype) !void {
    if (!peer.owner.options.pacing.enabled) return;
    const a = peer.owner.allocator;
    const state = try a.create(State);
    errdefer a.destroy(state);
    state.* = try State.init(a, peer.owner.options.pacing, peer.out.len, rate(peer), types.nowNs(peer.owner.io));
    errdefer state.deinit();
    state.timer.id = peer.timer.id;
    try @import("scheduler.zig").initOwner(peer.owner);
    peer.pacer = state;
}
pub fn deinit(peer: anytype) void {
    if (peer.pacer) |state| {
        @import("scheduler.zig").remove(peer);
        state.deinit();
        peer.owner.allocator.destroy(state);
        peer.pacer = null;
    }
}
fn delay(peer: anytype) u64 {
    return @as(u64, @min(peer.owner.options.pacing.max_queue_delay_ms, @max(1, peer.session.rx_rto / 4))) * std.time.ns_per_ms;
}
fn allow(context: ?*anyopaque, _: usize, _: u32) bool {
    const peer: *@import("../peer.zig").Peer = @ptrCast(@alignCast(context.?));
    const state = peer.pacer.?;
    const current = refreshRate(peer);
    state.rate(current);
    const slots: usize = if (peer.local.fec_data == 0) 1 else 2 * @as(usize, peer.local.fec_parity) + 2;
    // An empty queue with enough reservation credit for the worst-case FEC
    // group admits immediately without a clock read or bucket refill.
    if (state.count == 0 and state.blocked_ns == 0 and slots <= state.config.queue_packets and
        state.plan.credits >= @as(u128, slots) * state.stride * std.time.ns_per_s) return true;
    return state.permit(slots, types.nowNs(peer.owner.io), delay(peer));
}
fn earliest(context: ?*anyopaque, current: u32) u32 {
    const peer: *@import("../peer.zig").Peer = @ptrCast(@alignCast(context.?));
    const state = peer.pacer.?;
    if (state.count == 0) return current;
    return @truncate(state.earliest(types.nowNs(peer.owner.io)) / std.time.ns_per_ms);
}
pub const hooks: @import("../../session.zig").Output.Pacing = .{ .allow = allow, .earliest = earliest };

pub fn enqueue(peer: anytype, kind: crypto.Kind, bytes: []const u8) !void {
    const state = peer.pacer.?;
    const current = refreshRate(peer);
    state.rate(current);
    const now = types.nowNs(peer.owner.io);
    const cost = bytes.len + crypto.overheadFor(peer.keys.usesCompactHeader());
    // Uncontended immediate output needs neither plaintext ownership nor a
    // timer entry. A failed send still queues the accepted plaintext below.
    if (state.count == 0 and state.directReady(cost, now)) {
        state.blocked_ns = 0;
        const source = peer.local_source;
        peer.sendDirect(kind, bytes) catch |err| {
            try state.push(kind, bytes, source, cost, now);
            if (err == error.KeyUpdatePending) {
                state.waiting_key = true;
                const retry = @import("../key_updates/mod.zig").next(peer, peer.owner.operation_now_ms) orelse (peer.owner.operation_now_ms +| 1);
                const tail = (state.head + state.count - 1) % state.entries.len;
                state.entries[tail].ready_ns = @max(now +| 1, retry *| std.time.ns_per_ms);
            }
            return;
        };
        state.commitDirect(cost, now);
        return;
    }
    if (!state.permit(1, now, delay(peer))) return error.PacingDeferred;
    try state.push(kind, bytes, peer.local_source, cost, now);
    // Queue acceptance owns plaintext. A temporary I/O/key-confirmation error
    // keeps that accepted record for the next timer instead of duplicating it.
    drain(peer) catch {};
}
pub fn drain(peer: anytype) anyerror!void {
    const state = peer.pacer orelse return;
    if (state.draining) return;
    // A denied retransmission may be retired by an ACK before this timer.
    // Expire its wake-up so an otherwise idle peer does not keep polling.
    var now: u64 = 0;
    var have_now = false;
    if (state.blocked_ns > 0) {
        now = types.nowNs(peer.owner.io);
        have_now = true;
        if (state.blocked_ns <= now) state.blocked_ns = 0;
    }
    if (state.count == 0) return;
    const current = refreshRate(peer);
    state.draining = true;
    defer state.draining = false;
    const depth = peer.owner.output_depth;
    peer.owner.output_depth = 0;
    defer peer.owner.output_depth = depth;
    while (state.count > 0) {
        if (!have_now) {
            now = types.nowNs(peer.owner.io);
            have_now = true;
        }
        const entry = &state.entries[state.head];
        if (entry.ready_ns > now) break;
        state.rate(current);
        const cost = @as(usize, entry.len) + crypto.overheadFor(peer.keys.usesCompactHeader());
        const decision = state.actual.peek(cost, now);
        if (decision.bytes == 0) {
            entry.ready_ns = decision.ready_ns.?;
            break;
        }
        const source = peer.local_source;
        peer.local_source = entry.source;
        defer peer.local_source = source;
        peer.sendDirect(entry.kind, state.bytes[@as(usize, entry.offset)..][0..entry.len]) catch |err| {
            if (err == error.KeyUpdatePending) {
                state.waiting_key = true;
                const retry = @import("../key_updates/mod.zig").next(peer, peer.owner.operation_now_ms) orelse (peer.owner.operation_now_ms +| 1);
                entry.ready_ns = @max(now +| 1, retry *| std.time.ns_per_ms);
            }
            return err;
        };
        state.actual.commit(cost);
        state.waiting_key = false;
        now = types.nowNs(peer.owner.io);
        state.actual.last_ns = @max(state.actual.last_ns, now);
        state.consume(cost);
    }
}
pub fn flush(peer: anytype) !void {
    peer.session.flush() catch |err| {
        if (err != error.PacingDeferred or peer.pacer == null) return err;
    };
}
pub fn inputProgress(peer: anytype) void {
    const state = peer.pacer orelse return;
    if (!state.waiting_key or state.count == 0) return;
    state.waiting_key = false;
    state.entries[state.head].ready_ns = @min(state.entries[state.head].ready_ns, types.nowNs(peer.owner.io));
}
pub fn update(peer: anytype, now: u64) !void {
    peer.session.update(@truncate(now)) catch |err| {
        if (err != error.PacingDeferred or peer.pacer == null) return err;
    };
    if (peer.pacer != null and peer.session.pendingSend() > 0) try flush(peer);
}
pub fn readyNs(peer: anytype) ?u64 {
    const state = peer.pacer orelse return null;
    var at: u64 = std.math.maxInt(u64);
    if (state.count > 0) at = state.entries[state.head].ready_ns;
    if (state.blocked_ns > 0) at = @min(at, state.blocked_ns);
    return if (at == std.math.maxInt(u64)) null else at;
}
pub fn blocked(peer: anytype, at: u64, now: u64) u64 {
    const state = peer.pacer orelse return at;
    if (state.blocked_ns <= now * std.time.ns_per_ms) return at;
    return @max(at, (state.blocked_ns +| (std.time.ns_per_ms - 1)) / std.time.ns_per_ms);
}
test {
    _ = @import("allocation_test.zig");
    _ = @import("state_test.zig");
    _ = @import("runtime_test.zig");
}
