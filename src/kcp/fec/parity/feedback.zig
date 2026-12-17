//! Bounded directional loss reports carried by authenticated control records.
const wire = @import("../../wire.zig");
pub const State = struct {
    highest_received: u64 = 0,
    received_any: bool = false,
    maximum_gap: u8 = 0,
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

    pub fn receive(self: *align(1) State, number: u64) void {
        const gap = if (!self.received_any) number else if (number > self.highest_received) number - self.highest_received - 1 else return;
        self.maximum_gap = @max(self.maximum_gap, @as(u8, @intCast(@min(gap, 255))));
        self.highest_received = number;
        self.received_any = true;
    }
    pub fn query(self: *align(1) State, id: u32) ?u8 {
        if (!self.queried_any or wire.diff(id, self.received_query) > 0) {
            self.received_query = id;
            self.queried_any = true;
            self.cached_gap = self.maximum_gap;
        } else if (id == self.received_query) {
            // A lost reply must never turn an already reported burst into zero.
            self.cached_gap = @max(self.cached_gap, self.maximum_gap);
        } else return null;
        self.maximum_gap = 0;
        return self.cached_gap;
    }
    pub fn ready(self: *align(1) const State, prefix: u32, now_ms: u32) bool {
        const progress = wire.diff(prefix, self.report_prefix);
        const age = wire.diff(now_ms, self.probe_at);
        return self.reported and !self.pending and self.remote_gap < 2 and
            progress >= 0 and progress < 32 and age >= 0 and age <= 1000;
    }
    /// Adaptive partial parity retains a zero-gap report for its bounded age;
    /// retransmission invalidation still requires a fresh report after loss.
    pub fn partialReady(self: *align(1) const State, prefix: u32, now_ms: u32) bool {
        const progress = wire.diff(prefix, self.report_prefix);
        const age = wire.diff(now_ms, self.probe_at);
        return self.reported and !self.pending and self.remote_gap == 0 and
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
        return true;
    }
    /// Retransmission invalidates a prior clean report; a fresh matched report
    /// is required before adaptive partial parity can resume.
    pub fn invalidate(self: *align(1) State) void {
        self.reported = false;
        self.pending = false;
        self.attempts = 0;
    }
};
test {
    _ = @import("feedback_test.zig");
}
