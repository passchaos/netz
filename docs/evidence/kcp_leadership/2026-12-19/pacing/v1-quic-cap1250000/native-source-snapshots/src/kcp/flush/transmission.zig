//! Plan transmission changes; commit them only after packet packing succeeds.
const std = @import("std");
const wire = @import("../wire.zig");
const Segment = @import("../state.zig").Segment;
const loss = @import("loss.zig");
pub const Reason = enum { initial, timeout, fast, early };
const suppressed = std.math.maxInt(u32);
pub const Attempt = struct {
    timestamp: u32,
    transmissions: u32,
    rto: u32,
    resend_at: u32,
    reason: Reason,
    suppress_fast: bool = false,

    pub fn commit(self: Attempt, segment: *Segment) void {
        segment.timestamp = self.timestamp;
        segment.transmissions = self.transmissions;
        segment.rto = self.rto;
        segment.resend_at = self.resend_at;
        switch (self.reason) {
            .fast, .early => segment.fast_acks = if (self.suppress_fast) suppressed else 0,
            .timeout => if (self.suppress_fast) {
                segment.fast_acks = 0;
            },
            .initial => {},
        }
    }
};

/// Scan only retry conditions; payload and metadata wait until an actual send.
pub fn needed(k: anytype, previous: *const Segment) bool {
    return neededWithEarly(k, previous, false);
}
pub fn neededWithEarly(k: anytype, previous: *const Segment, allow_early: bool) bool {
    return neededWithSnapshot(loss.Snapshot.init(k), previous, allow_early);
}
pub inline fn neededWithSnapshot(snapshot: loss.Snapshot, previous: *const Segment, allow_early: bool) bool {
    if (previous.transmissions == 0 or wire.diff(snapshot.current, snapshot.timeout(previous)) >= 0) return true;
    if (snapshot.fast_resend == 0 or (snapshot.fast_limit != 0 and previous.transmissions > snapshot.fast_limit)) return false;
    if (snapshot.early) {
        if (previous.fast_acks == 0 or previous.fast_acks == suppressed) return false;
        const at = snapshot.deadline(previous, allow_early) orelse return false;
        return wire.diff(snapshot.current, at) >= 0;
    }
    return previous.fast_acks >= snapshot.fast_resend;
}

/// The caller has selected a send; determine its reason only on this path.
pub fn prepare(k: anytype, previous: *const Segment) Attempt {
    return prepareWithEarly(k, previous, false);
}
pub fn prepareWithEarly(k: anytype, previous: *const Segment, allow_early: bool) Attempt {
    return prepareWithSnapshot(k, previous, allow_early, loss.Snapshot.init(k));
}
pub inline fn prepareWithSnapshot(k: anytype, previous: *const Segment, allow_early: bool, snapshot: loss.Snapshot) Attempt {
    std.debug.assert(neededWithSnapshot(snapshot, previous, allow_early));
    const reason: Reason = if (previous.transmissions == 0)
        .initial
    else if (wire.diff(snapshot.current, snapshot.timeout(previous)) >= 0)
        .timeout
    else if (previous.fast_acks >= snapshot.fast_resend)
        .fast
    else
        .early;
    var rto = if (reason == .initial or (snapshot.early and (reason == .fast or reason == .early))) snapshot.rx_rto else previous.rto;
    if (reason == .timeout) {
        if (snapshot.timeout_rto != 0) rto = @max(rto, snapshot.rx_rto);
        rto +|= if (k.config.nodelay == 0) @max(rto, snapshot.rx_rto) else (if (k.config.nodelay == 1) rto else snapshot.rx_rto) / 2;
        // Keep serial-number deadlines in the unambiguous half range.
        rto = @min(rto, 0x7fffffff);
    }
    const extra = if (reason == .initial and k.config.nodelay == 0) snapshot.rx_rto / 8 else @as(u32, 0);
    return .{
        .timestamp = snapshot.current,
        .transmissions = if (reason == .initial) 1 else previous.transmissions +| 1,
        .rto = rto,
        .resend_at = snapshot.current +% rto +% extra,
        .reason = reason,
        .suppress_fast = snapshot.early,
    };
}
test {
    _ = @import("transmission_test.zig");
}
