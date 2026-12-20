//! RTT-aware gap deadlines shared by flush selection and the public timer API.
const std = @import("std");
const wire = @import("../wire.zig");
const Segment = @import("../state.zig").Segment;
const adaptive = @import("../congestion/adaptive.zig");

/// Immutable loss inputs for one flush or timer scan. Segment mutation cannot
/// force repeated configuration and RTT reads inside the send-buffer loop.
pub const Snapshot = struct {
    current: u32,
    rx_rto: u32,
    timeout_rto: u32,
    gap_margin: ?u32,
    fast_resend: u32,
    fast_limit: u32,
    early: bool,

    pub fn init(k: anytype) Snapshot {
        return .{
            .current = k.current,
            .rx_rto = k.rx_rto,
            .timeout_rto = if (k.config.early_retransmit and k.rtt_sampled) k.rx_rto else 0,
            .gap_margin = margin(k),
            .fast_resend = k.config.fast_resend,
            .fast_limit = k.config.fast_limit,
            .early = k.config.early_retransmit,
        };
    }
    pub inline fn timeout(self: Snapshot, previous: *const Segment) u32 {
        // Stable estimates preserve the original budget without arithmetic.
        // A validated RTO increase extends it while retaining existing backoff.
        if (self.timeout_rto > previous.rto) {
            @branchHint(.unlikely);
            return previous.resend_at +% (self.timeout_rto - previous.rto);
        }
        return previous.resend_at;
    }
    pub inline fn deadline(self: Snapshot, previous: *const Segment, allow_early: bool) ?u32 {
        const delay = self.gap_margin orelse return null;
        if (previous.transmissions == 0 or previous.fast_acks == 0 or previous.fast_acks == std.math.maxInt(u32)) return null;
        if (self.fast_limit != 0 and previous.transmissions > self.fast_limit) return null;
        if (previous.fast_acks < self.fast_resend and !allow_early) return null;
        const at = previous.timestamp +% delay;
        // Preserve the gap signal just before an earlier ordinary timeout.
        const rto = self.timeout(previous);
        return if (wire.diff(at, rto) >= 0) rto -% 1 else at;
    }
};

pub fn margin(k: anytype) ?u32 {
    if (!k.config.early_retransmit or !k.rtt_sampled or k.config.fast_resend == 0) return null;
    const inflation = k.smoothed_rtt -| @as(u32, k.minimum_rtt_ms);
    const threshold = @max(@as(u32, 1), @as(u32, k.minimum_rtt_ms) / 16);
    const jitter_grace = if (k.rtt_variance > 1 or inflation > threshold) k.config.interval_ms else 0;
    const reorder = @max(k.rtt_variance *| 3, @max(k.config.reorder_grace_ms, jitter_grace));
    return @min(k.smoothed_rtt +| reorder, 0x7ffffffe);
}
pub fn canEarly(k: anytype) bool {
    if (k.send_queue.items.len == 0) return true;
    var window: u32 = @min(k.config.send_window, k.remote_window);
    if (k.config.congestion_control) window = @min(window, k.cwnd);
    return wire.diff(k.send_next, k.send_una +% window) >= 0;
}
pub fn due(k: anytype, now: u32) bool {
    if (!k.config.early_retransmit or k.send_buffer.items.len == 0) return false;
    const snapshot = Snapshot.init(k);
    const spacing = adaptive.timeoutSpacing(k, now);
    const allow_early = if (snapshot.gap_margin != null) canEarly(k) else false;
    for (k.send_buffer.items) |*segment| {
        // Check and update must agree about ordinary retry deadlines too,
        // including an unsampled direction or a failed initial output.
        const deadline = snapshot.timeout(segment);
        if (wire.diff(now, if (spacing) |wait| wait.deadline(segment, deadline) else deadline) >= 0) return true;
        if (segment.fast_acks == 0 or segment.fast_acks == std.math.maxInt(u32)) continue;
        const at = snapshot.deadline(segment, allow_early) orelse continue;
        if (wire.diff(now, at) >= 0) return true;
    }
    return false;
}
