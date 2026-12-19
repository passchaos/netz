//! Bounded evidence that recent authenticated cumulative progress is loss-free.
const wire = @import("../../wire.zig");
/// Half of the 32-event qualification window is enough to prefetch a fresh
/// receiver report, so adaptation starts immediately once the full window
/// completes instead of waiting another round trip on short transfers.
pub const query_progress: u8 = 16;
pub const State = struct {
    enabled: bool = false,
    clean: u8 = 0,
    last_at: u32 = 0,
    pub fn reset(self: *align(1) State) void {
        self.clean = 0;
    }
    pub fn progress(self: *align(1) State, now_ms: u32) void {
        const age = wire.diff(now_ms, self.last_at);
        if (self.clean != 0 and (age < 0 or age > 1000)) self.clean = 0;
        self.clean = @min(32, self.clean + 1);
        self.last_at = now_ms;
    }
    pub fn queryable(self: *align(1) const State, now_ms: u32) bool {
        if (!self.enabled or self.clean < query_progress) return false;
        const age = wire.diff(now_ms, self.last_at);
        return age >= 0 and age <= 1000;
    }
    pub fn qualified(self: *align(1) const State, now_ms: u32) bool {
        if (!self.enabled or self.clean < 32) return false;
        const age = wire.diff(now_ms, self.last_at);
        return age >= 0 and age <= 1000;
    }
};
test {
    _ = @import("partial_test.zig");
}
