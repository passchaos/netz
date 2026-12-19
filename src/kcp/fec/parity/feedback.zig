//! Bounded directional loss reports carried by authenticated control records.
const wire = @import("../../wire.zig");
const window_bits = 256;
const word_count = window_bits / 64;
/// A run starting inside this recent sequence distance may still contain a
/// reordered packet in flight, so one missing record is tolerated; longer
/// runs still report the burst beyond that allowance.
const guard_bits = 8;
pub const State = struct {
    highest_received: u64 = 0,
    history_start: u64 = 0,
    received_mask: [word_count]u64 = @splat(0),
    received_any: bool = false,
    received_query: u32 = 0,
    queried_any: bool = false,
    cached_gap: u8 = 0,
    sent_query: u32 = 0,
    sent_any: bool = false,
    query_prefix: u32 = 0,
    report_prefix: u32 = 0,
    probe_at: u32 = 0,
    reported: bool = false,
    remote_gap: u8 = 0,
    pending: bool = false,
    attempts: u8 = 0,
    next_at: u32 = 0,
    cooling: bool = false,
    allowed_at: u32 = 0,
    clean_prefix: u32 = 0,
    clean_at: u32 = 0,
    clean_valid: bool = false,

    fn shift(self: *align(1) State, delta: usize) void {
        if (delta >= window_bits) {
            self.received_mask = @splat(0);
            self.received_mask[0] = 1;
            return;
        }
        const word_shift = delta / 64;
        const bit_shift: u6 = @intCast(delta % 64);
        var out: [word_count]u64 = @splat(0);
        if (bit_shift == 0) {
            var i = word_shift;
            while (i < word_count) : (i += 1) out[i] = self.received_mask[i - word_shift];
        } else {
            const inverse: u6 = @intCast(64 - @as(u7, bit_shift));
            var i = word_shift;
            while (i < word_count) : (i += 1) {
                const source = i - word_shift;
                var value = self.received_mask[source] << bit_shift;
                if (source > 0) value |= self.received_mask[source - 1] >> inverse;
                out[i] = value;
            }
        }
        out[0] |= 1;
        self.received_mask = out;
    }
    fn currentGap(self: *align(1) const State) u8 {
        if (!self.received_any) return 0;
        const span = self.highest_received - self.history_start;
        const max_distance: usize = @intCast(@min(span, window_bits - 1));
        var best: u8 = 0;
        var run: u8 = 0;
        var run_start: usize = 0;
        var i: usize = 1;
        while (i <= max_distance) : (i += 1) {
            const word = self.received_mask[i / 64];
            if (((word >> @intCast(i % 64)) & 1) != 0) {
                if (run > 0) {
                    const candidate = if (run_start < guard_bits) run -| 1 else run;
                    if (candidate > best) best = candidate;
                    run = 0;
                }
            } else {
                if (run == 0) run_start = i;
                run +|= 1;
            }
        }
        // Every position up to the tracked history start is known, so a
        // trailing run at that boundary is missing rather than unknown.
        if (run > 0) {
            const candidate = if (run_start < guard_bits) run -| 1 else run;
            if (candidate > best) best = candidate;
        }
        return best;
    }
    pub fn receive(self: *align(1) State, number: u64) void {
        if (!self.received_any) {
            self.highest_received = number;
            self.history_start = number;
            self.received_mask = @splat(0);
            self.received_mask[0] = 1;
            self.received_any = true;
            return;
        }
        if (number > self.highest_received) {
            const delta: usize = @intCast(@min(number - self.highest_received, window_bits));
            self.shift(delta);
            self.highest_received = number;
            return;
        }
        if (number < self.history_start) return;
        const distance = self.highest_received - number;
        if (distance < window_bits) {
            self.received_mask[@intCast(distance / 64)] |= @as(u64, 1) << @intCast(distance % 64);
        }
    }
    /// Reported older history is discarded, while recent holes remain tracked
    /// so a reordered packet can fill them and a real loss is reported once it
    /// ages past the reorder guard.
    fn retainRecent(self: *align(1) State) void {
        if (!self.received_any) return;
        const retained: u64 = @min(self.highest_received, guard_bits - 1);
        const floor = self.highest_received - retained;
        if (floor > self.history_start) self.history_start = floor;
        self.received_mask[0] &= (@as(u64, 1) << @intCast(guard_bits)) - 1;
        self.received_mask[1] = 0;
        self.received_mask[2] = 0;
        self.received_mask[3] = 0;
    }
    pub fn query(self: *align(1) State, id: u32) ?u8 {
        const gap = self.currentGap();
        if (!self.queried_any or wire.diff(id, self.received_query) > 0) {
            self.received_query = id;
            self.queried_any = true;
            self.cached_gap = gap;
        } else if (id == self.received_query) {
            // A lost reply must never turn an already reported burst into zero.
            self.cached_gap = @max(self.cached_gap, gap);
        } else return null;
        self.retainRecent();
        return self.cached_gap;
    }
    pub fn ready(self: *align(1) const State, prefix: u32, now_ms: u32) bool {
        const progress = wire.diff(prefix, self.report_prefix);
        const age = wire.diff(now_ms, self.probe_at);
        return self.reported and !self.pending and self.remote_gap < 2 and
            progress >= 0 and progress < 32 and age >= 0 and age <= 1000;
    }
    /// Adaptive partial/full parity retains a single-gap report for its bounded
    /// age even while another query is pending; retransmission invalidation
    /// still requires a fresh report after loss.
    pub fn partialReady(self: *align(1) const State, prefix: u32, now_ms: u32) bool {
        if (self.clean_valid) {
            const progress = wire.diff(prefix, self.clean_prefix);
            const age = wire.diff(now_ms, self.clean_at);
            return self.remote_gap < 2 and progress >= 0 and age >= 0 and age <= 1000;
        }
        const progress = wire.diff(prefix, self.report_prefix);
        const age = wire.diff(now_ms, self.probe_at);
        return self.reported and !self.pending and self.remote_gap < 2 and
            progress >= 0 and age >= 0 and age <= 1000;
    }
    pub fn allowed(self: *align(1) State, now_ms: u32) bool {
        if (self.pending) return false;
        if (self.cooling) {
            if (wire.diff(now_ms, self.allowed_at) < 0) return false;
            self.cooling = false;
        }
        return true;
    }
    pub fn start(self: *align(1) State, prefix: u32, now_ms: u32) void {
        self.sent_query +%= 1;
        self.sent_any = true;
        self.query_prefix = prefix;
        self.probe_at = now_ms;
        self.reported = false;
        self.pending = true;
        self.attempts = 0;
        self.next_at = now_ms;
    }
    pub fn attempt(self: *align(1) State, now_ms: u32, interval_ms: u32) ?u32 {
        if (!self.pending or wire.diff(now_ms, self.next_at) < 0) return null;
        if (self.attempts == 3) {
            self.pending = false;
            self.cooling = true;
            self.allowed_at = now_ms +% 1000;
            return null;
        }
        self.attempts += 1;
        self.next_at = now_ms +% @min(1000, @max(20, interval_ms));
        return self.sent_query;
    }
    pub fn report(self: *align(1) State, id: u32, gap: u8, now_ms: u32) bool {
        const age = wire.diff(now_ms, self.probe_at);
        if (!self.sent_any or self.attempts == 0 or id != self.sent_query or age < 0 or age > 1000) return false;
        self.remote_gap = if (self.reported) @max(self.remote_gap, gap) else gap;
        self.report_prefix = self.query_prefix;
        self.reported = true;
        self.pending = false;
        self.cooling = false;
        if (gap < 2) {
            self.clean_prefix = self.query_prefix;
            self.clean_at = now_ms;
            self.clean_valid = true;
        } else self.clean_valid = false;
        return true;
    }
    /// Retransmission invalidates a prior clean report; a fresh matched report
    /// is required before adaptive parity can resume.
    pub fn invalidate(self: *align(1) State) void {
        self.reported = false;
        self.pending = false;
        self.attempts = 0;
        self.clean_valid = false;
    }
};
test {
    _ = @import("feedback_test.zig");
}
