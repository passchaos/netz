//! Plan transmission changes; commit them only after packet packing succeeds.
const std = @import("std");
const wire = @import("../wire.zig");
const Segment = @import("../state.zig").Segment;
pub const Reason = enum { initial, timeout, fast };
pub const Attempt = struct {
    timestamp: u32,
    transmissions: u32,
    rto: u32,
    resend_at: u32,
    reason: Reason,

    pub fn commit(self: Attempt, segment: *Segment) void {
        segment.timestamp = self.timestamp;
        segment.transmissions = self.transmissions;
        segment.rto = self.rto;
        segment.resend_at = self.resend_at;
        if (self.reason == .fast) segment.fast_acks = 0;
    }
};

/// Scan only retry conditions; payload and metadata wait until an actual send.
pub fn needed(k: anytype, previous: *const Segment) bool {
    if (previous.transmissions == 0 or wire.diff(k.current, previous.resend_at) >= 0) return true;
    return k.config.fast_resend > 0 and previous.fast_acks >= k.config.fast_resend and
        (k.config.fast_limit == 0 or previous.transmissions <= k.config.fast_limit);
}

/// The caller has selected a send; determine its reason only on this path.
pub fn prepare(k: anytype, previous: *const Segment) Attempt {
    std.debug.assert(needed(k, previous));
    const reason: Reason = if (previous.transmissions == 0)
        .initial
    else if (wire.diff(k.current, previous.resend_at) >= 0)
        .timeout
    else
        .fast;
    var rto = if (reason == .initial) k.rx_rto else previous.rto;
    if (reason == .timeout) {
        rto +|= if (k.config.nodelay == 0) @max(rto, k.rx_rto) else (if (k.config.nodelay == 1) rto else k.rx_rto) / 2;
        // Keep serial-number deadlines in the unambiguous half range.
        rto = @min(rto, 0x7fffffff);
    }
    const extra = if (reason == .initial and k.config.nodelay == 0) k.rx_rto / 8 else @as(u32, 0);
    return .{
        .timestamp = k.current,
        .transmissions = if (reason == .initial) 1 else previous.transmissions +| 1,
        .rto = rto,
        .resend_at = k.current +% rto +% extra,
        .reason = reason,
    };
}
