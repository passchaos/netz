//! Owned segment queues and bounded configuration, shared by receive and flush.
const std = @import("std");
const wire = @import("wire.zig");
pub const Config = struct {
    mtu: u32 = 1400,
    send_window: u16 = 32,
    receive_window: u16 = 128,
    interval_ms: u32 = 100,
    /// 0: standard RTO backoff, 1: 1.5x segment RTO, 2: half current RTT RTO.
    nodelay: u2 = 0,
    minimum_rto_ms: ?u32 = null,
    fast_resend: u32 = 0,
    fast_limit: u32 = 5,
    congestion_control: bool = true,
    stream: bool = false,
    dead_link: u32 = 20,
    max_send_segments: usize = 4096,
    max_pending_acks: usize = 8192,
    /// Zero preserves caller/update-driven ACK output; one ACKs every segment.
    ack_flush_threshold: u16 = 0,
    /// Independent maximum ACK delay, zero uses the ordinary update interval.
    ack_max_delay_ms: u32 = 0,
    /// Promptly acknowledge gaps and duplicates to accelerate peer recovery.
    ack_on_reorder: bool = false,
    /// Honor retry deadlines independently of the periodic flush. Gap retries
    /// wait for RTT plus a bounded reorder margin; one ACK permits an early
    /// retry without new segments, then fast/early retries wait for their RTO.
    early_retransmit: bool = false,
    /// Extra grace for lower-layer recovery, independent of sampled variance.
    reorder_grace_ms: u16 = 0,

    pub fn validate(self: Config) error{InvalidConfig}!void {
        if (self.mtu < 50 or self.mtu > 65507 or self.send_window == 0 or
            self.receive_window < 128 or self.interval_ms < 10 or self.interval_ms > 5000 or
            self.dead_link == 0 or self.max_send_segments == 0 or self.max_pending_acks == 0 or
            self.ack_max_delay_ms > 5000 or self.reorder_grace_ms > 5000 or self.ack_flush_threshold > self.max_pending_acks or
            (self.minimum_rto_ms != null and (self.minimum_rto_ms.? == 0 or self.minimum_rto_ms.? > 60000)))
            return error.InvalidConfig;
    }
};
pub const Stats = struct {
    datagrams_sent: u64 = 0,
    bytes_sent: u64 = 0,
    segments_sent: u64 = 0,
    timeout_retransmits: u64 = 0,
    /// Includes explicitly enabled early retransmissions.
    fast_retransmits: u64 = 0,
};
pub const Segment = struct {
    data: []u8,
    fragment: u8 = 0,
    sequence: u32 = 0,
    timestamp: u32 = 0,
    resend_at: u32 = 0,
    rto: u32 = 0,
    fast_acks: u32 = 0,
    transmissions: u32 = 0,
};
pub const Queue = std.ArrayList(Segment);
pub fn discard(q: *Queue, allocator: std.mem.Allocator, count: usize) void {
    for (q.items[0..count]) |s| allocator.free(s.data);
    removePrefix(q, count);
}
pub fn removePrefix(q: *Queue, count: usize) void {
    if (count == 0) return;
    const tail = q.items[count..];
    @memmove(q.items[0..tail.len], tail);
    q.items.len = tail.len;
}
pub fn release(q: *Queue, allocator: std.mem.Allocator) void {
    discard(q, allocator, q.items.len);
    q.deinit(allocator);
}
pub const Ack = struct {
    sequence: u32,
    timestamp: u32,
    /// Cumulative receive progress when this ACK was queued. Batched ACKs
    /// retain their per-arrival progress instead of all advertising the final
    /// receive cursor, preserving peer RTT and retirement behavior.
    unacknowledged: ?u32 = null,
};

pub fn promote(k: anytype) !void {
    var count: usize = 0;
    for (k.receive_buffer.items) |s| {
        if (s.sequence != k.receive_next +% @as(u32, @intCast(count)) or
            k.receive_queue.items.len + count >= k.config.receive_window) break;
        count += 1;
    }
    try k.receive_queue.ensureUnusedCapacity(k.allocator, count);
    k.receive_queue.appendSliceAssumeCapacity(k.receive_buffer.items[0..count]);
    removePrefix(&k.receive_buffer, count);
    k.receive_next +%= @intCast(count);
}
pub fn shrink(k: anytype) void {
    k.send_una = if (k.send_buffer.items.len > 0) k.send_buffer.items[0].sequence else k.send_next;
}
pub fn updateRtt(k: anytype, rtt: u32) void {
    const minimum: u16 = @intCast(@min(rtt, std.math.maxInt(u16)));
    k.minimum_rtt_ms = if (!k.rtt_sampled) minimum else @min(k.minimum_rtt_ms, minimum);
    if (k.smoothed_rtt == 0) {
        k.smoothed_rtt = rtt;
        k.rtt_variance = rtt / 2;
    } else {
        const delta = if (rtt > k.smoothed_rtt) rtt - k.smoothed_rtt else k.smoothed_rtt - rtt;
        k.rtt_variance = @intCast((@as(u64, k.rtt_variance) * 3 + delta) / 4);
        k.smoothed_rtt = @max(1, @as(u32, @intCast((@as(u64, k.smoothed_rtt) * 7 + rtt) / 8)));
    }
    k.rtt_sampled = true;
    recomputeRto(k);
}
pub fn recomputeRto(k: anytype) void {
    const minimum = k.config.minimum_rto_ms orelse (if (k.config.nodelay > 0) @as(u32, 30) else 100);
    if (!k.rtt_sampled) {
        k.rx_rto = @max(k.rx_rto, minimum);
        return;
    }
    k.rx_rto = @intCast(std.math.clamp(@as(u64, k.smoothed_rtt) + @max(k.config.interval_ms, @as(u64, k.rtt_variance) * 4), minimum, 60000));
}
