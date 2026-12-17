//! Plan transmission changes; commit them only after packet packing succeeds.
const wire = @import("../wire.zig");
const Segment = @import("../state.zig").Segment;
pub const Reason = enum { initial, timeout, fast };
pub const Attempt = struct { segment: Segment, reason: Reason };
pub fn prepare(k: anytype, previous: Segment) ?Attempt {
    var segment = previous;
    var reason: Reason = undefined;
    if (segment.transmissions == 0) {
        reason = .initial;
        segment.transmissions = 1;
        segment.rto = k.rx_rto;
        segment.resend_at = k.current +% segment.rto +% (if (k.config.nodelay == 0) k.rx_rto / 8 else @as(u32, 0));
    } else if (wire.diff(k.current, segment.resend_at) >= 0) {
        reason = .timeout;
        segment.transmissions +|= 1;
        segment.rto +|= if (k.config.nodelay == 0) @max(segment.rto, k.rx_rto) else (if (k.config.nodelay == 1) segment.rto else k.rx_rto) / 2;
        segment.rto = @min(segment.rto, 0x7fffffff);
        segment.resend_at = k.current +% segment.rto;
    } else if (k.config.fast_resend > 0 and segment.fast_acks >= k.config.fast_resend and
        (k.config.fast_limit == 0 or segment.transmissions <= k.config.fast_limit))
    {
        reason = .fast;
        segment.transmissions +|= 1;
        segment.fast_acks = 0;
        segment.resend_at = k.current +% segment.rto;
    } else return null;
    segment.timestamp = k.current;
    return .{ .segment = segment, .reason = reason };
}
