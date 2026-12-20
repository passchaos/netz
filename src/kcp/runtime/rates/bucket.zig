//! Independent integer token bucket for accepted application bytes.
const std = @import("std");
const unit = std.time.ns_per_s;
pub const Config = struct {
    bytes_per_second: u64 = 0,
    burst_bytes: u64 = 0,
    pub fn validate(self: Config) !void {
        if (self.bytes_per_second == 0 and self.burst_bytes != 0) return error.InvalidRateLimit;
    }
    pub fn effective(self: Config) Config {
        return .{ .bytes_per_second = self.bytes_per_second, .burst_bytes = if (self.burst_bytes == 0) self.bytes_per_second else self.burst_bytes };
    }
};
pub const Decision = struct { bytes: usize, ready_ns: ?u64 = null };
pub const Bucket = struct {
    config: Config,
    capacity: u128,
    credits: u128,
    last_ns: u64,
    pub fn init(config: Config, now: u64) !Bucket {
        try config.validate();
        if (config.bytes_per_second == 0) return error.InvalidRateLimit;
        const effective = config.effective();
        const capacity = @as(u128, effective.burst_bytes) * unit;
        return .{ .config = effective, .capacity = capacity, .credits = capacity, .last_ns = now };
    }
    pub fn peek(self: *Bucket, desired: usize, now: u64) Decision {
        // Backward or repeated clock samples and a full bucket need no refill
        // arithmetic; only advance the clock to the newest sample.
        if (now > self.last_ns) {
            if (self.credits < self.capacity) {
                const refill = @as(u128, now - self.last_ns) * self.config.bytes_per_second;
                self.credits += @min(refill, self.capacity - self.credits);
            }
            self.last_ns = now;
        }
        const bytes: usize = @intCast(@min(@as(u64, desired), self.config.burst_bytes));
        const required = @as(u128, bytes) * unit;
        if (required <= self.credits) return .{ .bytes = bytes };
        const rate = self.config.bytes_per_second;
        const delay = (required - self.credits + rate - 1) / rate;
        return .{ .bytes = 0, .ready_ns = self.last_ns +| @as(u64, @intCast(@min(delay, std.math.maxInt(u64)))) };
    }
    /// Charge only the exact application prefix actually accepted by ARQ.
    pub fn commit(self: *Bucket, bytes: usize) void {
        const used = @as(u128, bytes) * unit;
        std.debug.assert(used <= self.credits);
        self.credits -= used;
    }
};

test "fractional nanosecond credits never admit a byte early" {
    var bucket = try Bucket.init(.{ .bytes_per_second = 3, .burst_bytes = 1 }, 0);
    try std.testing.expectEqual(@as(usize, 1), bucket.peek(1, 0).bytes);
    bucket.commit(1);
    const decision = bucket.peek(1, 333333333);
    try std.testing.expectEqual(@as(usize, 0), decision.bytes);
    try std.testing.expectEqual(@as(?u64, 333333334), decision.ready_ns);
    try std.testing.expectEqual(@as(usize, 1), bucket.peek(1, 333333334).bytes);
}
test "uncommitted and partial application prefixes consume only their bytes" {
    var bucket = try Bucket.init(.{ .bytes_per_second = 1000, .burst_bytes = 100 }, 0);
    try std.testing.expectEqual(@as(usize, 64), bucket.peek(64, 0).bytes);
    try std.testing.expectEqual(@as(usize, 64), bucket.peek(64, 0).bytes);
    bucket.commit(10);
    try std.testing.expectEqual(@as(usize, 90), bucket.peek(90, 0).bytes);
    try std.testing.expectEqual(@as(?u64, 10000000), bucket.peek(100, 0).ready_ns);
    bucket.commit(64);
    try std.testing.expectEqual(@as(usize, 0), bucket.peek(64, 37000000).bytes);
    try std.testing.expectEqual(@as(?u64, 38000000), bucket.peek(64, 37000000).ready_ns);
    try std.testing.expectEqual(@as(usize, 64), bucket.peek(64, 38000000).bytes);
}
test "every sampled interval obeys burst plus elapsed application rate" {
    const config: Config = .{ .bytes_per_second = 10000, .burst_bytes = 512 };
    var bucket = try Bucket.init(config, 0);
    var rng = std.Random.DefaultPrng.init(93271);
    const random = rng.random();
    var times: [1000]u64 = undefined;
    var before: [1000]u128 = undefined;
    var total: u128 = 0;
    var now: u64 = 0;
    for (0..times.len) |index| {
        now += random.intRangeAtMost(u64, 0, 2000000);
        const desired = random.intRangeAtMost(usize, 0, 1024);
        var decision = bucket.peek(desired, now);
        if (decision.ready_ns) |ready| {
            now = ready;
            decision = bucket.peek(desired, now);
        }
        times[index] = now;
        before[index] = total;
        const accepted = random.intRangeAtMost(usize, 0, decision.bytes);
        bucket.commit(accepted);
        total += accepted;
        for (0..8) |_| {
            const start = random.intRangeAtMost(usize, 0, index);
            const maximum = @as(u128, config.burst_bytes) * unit + @as(u128, config.bytes_per_second) * (now - times[start]);
            try std.testing.expect((total - before[start]) * unit <= maximum);
        }
    }
}
test "maximum counters and backward clock samples cannot overflow credits" {
    const maximum = std.math.maxInt(u64);
    var bucket = try Bucket.init(.{ .bytes_per_second = maximum, .burst_bytes = std.math.maxInt(usize) }, 0);
    try std.testing.expectEqual(@as(usize, 1), bucket.peek(1, 0).bytes);
    bucket.commit(1);
    try std.testing.expectEqual(std.math.maxInt(usize), bucket.peek(std.math.maxInt(usize), maximum).bytes);
    bucket.commit(std.math.maxInt(usize));
    const decision = bucket.peek(1, maximum - 1);
    try std.testing.expectEqual(@as(usize, 0), decision.bytes);
    try std.testing.expectEqual(@as(?u64, maximum), decision.ready_ns);
}
