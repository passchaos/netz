//! Bottleneck-aware congestion probing using smoothed RTT queue delay.
//!
//! KCP's legacy additive avoidance grows one segment per RTT, which leaves
//! bandwidth-limited and long-RTT paths underutilized. After the configured
//! slow-start threshold this state probes with slow-start-like growth while
//! the smoothed RTT stays near the path minimum, then backs off once and holds
//! while queue delay persists, returning to conservative additive probing.
//! Measurable paths that remain queue-free accelerate to threefold growth per
//! round trip so a small configured initial window still reaches capacity
//! promptly. Loss recovery keeps its existing reductions. A bounded RTO cushion
//! applies only while multiple records are in flight, avoiding spurious
//! timeouts under queueing without delaying single-record recovery. State lives
//! after the owned packet buffer so hot Peer/Session layouts stay unchanged.
const std = @import("std");

pub const State = struct {
    probing: bool = true,
    last_reduce_ms: u32 = 0,
};

pub const storage_size = @sizeOf(State);

pub fn state(k: anytype) *align(1) State {
    const bytes = k.packet_buffer.ptr[k.packet_buffer.len .. k.packet_buffer.len + storage_size];
    return std.mem.bytesAsValue(State, bytes);
}

pub fn init(k: anytype) void {
    state(k).* = .{};
}

fn delayThreshold(k: anytype) u32 {
    const min_rtt: u32 = k.minimum_rtt_ms;
    return @max(@as(u32, 2), min_rtt / 3);
}

fn slowStartDelayThreshold(k: anytype) u32 {
    const min_rtt: u32 = k.minimum_rtt_ms;
    return @max(@as(u32, 4), min_rtt);
}

fn delayed(k: anytype) bool {
    if (!k.rtt_sampled) return false;
    const min_rtt: u32 = k.minimum_rtt_ms;
    if (min_rtt == 0) return false;
    return k.smoothed_rtt > min_rtt + delayThreshold(k);
}

/// Paths with a measurable base RTT and no observed queueing grow threefold
/// per round trip instead of doubling, so bandwidth-limited links reach their
/// capacity sooner without changing the configured initial window. Local
/// sub-millisecond paths keep the original probing growth.
fn queueFree(k: anytype, min_rtt: u32) bool {
    if (!k.rtt_sampled or min_rtt < 5) return false;
    const margin = @max(@as(u32, 1), min_rtt / 10);
    return k.smoothed_rtt <= min_rtt + margin;
}

pub fn delayExit(k: anytype) bool {
    if (!k.config.congestion_control or !k.rtt_sampled) return false;
    const min_rtt: u32 = k.minimum_rtt_ms;
    if (min_rtt == 0) return false;
    return k.smoothed_rtt > min_rtt + slowStartDelayThreshold(k);
}

pub fn exitSlowStart(k: anytype, mss: u32) void {
    const s = state(k);
    s.probing = false;
    s.last_reduce_ms = k.current;
    k.ssthresh = @max(2, k.cwnd);
    k.increment = @as(u64, k.cwnd) * mss;
}

pub fn ack(k: anytype, mss: u32) void {
    const s = state(k);
    if (k.config.congestion_control and k.rtt_sampled and k.send_buffer.items.len > 1) {
        const floor = k.smoothed_rtt +| 40;
        if (k.rx_rto < floor) k.rx_rto = floor;
    }
    const min_rtt: u32 = k.minimum_rtt_ms;
    if (delayed(k)) {
        if (s.probing) {
            s.probing = false;
            s.last_reduce_ms = k.current;
            k.cwnd = @max(2, k.cwnd -| @max(1, k.cwnd / 8));
            k.increment = @as(u64, k.cwnd) * mss;
        }
        return;
    }
    if (s.probing) {
        const grow: u32 = if (queueFree(k, min_rtt)) 2 else 1;
        k.cwnd += grow;
        k.increment += @as(u64, grow) * mss;
        return;
    }
    k.increment = @max(k.increment, mss);
    k.increment += @as(u64, mss) * mss / k.increment + mss / 16;
    if ((@as(u64, k.cwnd) + 1) * mss <= k.increment) k.cwnd = @intCast((k.increment + mss - 1) / mss);
}
