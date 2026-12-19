//! Bounded owned plaintext and two rate budgets: reservation and actual send.
const std = @import("std");
const Bucket = @import("../rates/bucket.zig").Bucket;
const Config = @import("config.zig").Config;
const Kind = @import("../../crypto/wire.zig").Kind;
const Source = @import("../source_info.zig").Info;
pub const Entry = struct { len: u16, cost: u32, ready_ns: u64, admitted_rate: u64, kind: Kind, source: ?Source };
pub const State = struct {
    config: Config,
    plan: Bucket,
    actual: Bucket,
    bytes: []u8,
    entries: []Entry,
    stride: usize,
    head: usize = 0,
    count: usize = 0,
    blocked_ns: u64 = 0,
    draining: bool = false,
    waiting_key: bool = false,
    sent: u64 = 0,
    charged_bytes: u64 = 0,
    peak: usize = 0,
    timer: @import("../timer_queue.zig").Node = .{ .id = 0 },

    pub fn init(a: std.mem.Allocator, config: Config, mtu: usize, initial_rate: u64, now: u64) !State {
        const bytes = try a.alloc(u8, try std.math.mul(usize, mtu, config.queue_packets));
        errdefer a.free(bytes);
        const entries = try a.alloc(Entry, config.queue_packets);
        errdefer a.free(entries);
        const bucket = try Bucket.init(.{ .bytes_per_second = initial_rate, .burst_bytes = mtu * config.burst_packets }, now);
        return .{ .config = config, .plan = bucket, .actual = bucket, .bytes = bytes, .entries = entries, .stride = mtu };
    }
    pub fn deinit(self: *State, a: std.mem.Allocator) void {
        a.free(self.entries);
        a.free(self.bytes);
    }
    pub fn rate(self: *State, value: u64) void {
        self.plan.config.bytes_per_second = value;
        // Finish the bounded reservations already granted before a window/RTT
        // change. Slowing that queue inflates ACK RTT and feeds back into a
        // still lower rate. New PUSH admission continues at the current rate.
        const granted = if (self.count == 0) 0 else self.entries[self.head].admitted_rate;
        self.actual.config.bytes_per_second = @max(value, granted);
    }
    pub fn permit(self: *State, slots: usize, now: u64, delay_ns: u64) bool {
        if (slots > self.entries.len - self.count) {
            self.blocked_ns = if (self.count > 0) @max(now +| 1, self.entries[self.head].ready_ns) else now +| std.time.ns_per_ms;
            return false;
        }
        var trial = self.plan;
        const decision = trial.peek(slots * self.stride, now);
        const at = decision.ready_ns orelse now;
        if (at > now +| delay_ns) {
            self.blocked_ns = @max(now +| 1, at -| delay_ns);
            return false;
        }
        self.blocked_ns = 0;
        return true;
    }
    pub fn push(self: *State, kind: Kind, bytes: []const u8, source: ?Source, cost: usize, now: u64) !void {
        if (bytes.len > self.stride or cost > self.plan.config.burst_bytes) return error.MessageOversize;
        if (self.count == self.entries.len) return error.PacingDeferred;
        const decision = self.plan.peek(cost, now);
        const at = decision.ready_ns orelse @max(now, self.plan.last_ns);
        if (decision.bytes == 0) _ = self.plan.peek(cost, at);
        self.plan.commit(cost);
        const index = (self.head + self.count) % self.entries.len;
        @memcpy(self.bytes[index * self.stride ..][0..bytes.len], bytes);
        self.entries[index] = .{ .len = @intCast(bytes.len), .cost = @intCast(cost), .ready_ns = at, .admitted_rate = self.plan.config.bytes_per_second, .kind = kind, .source = source };
        self.count += 1;
        self.peak = @max(self.peak, self.count);
    }
    pub fn earliest(self: *const State, now: u64) u64 {
        return if (self.count == 0) now else @max(now, self.entries[(self.head + self.count - 1) % self.entries.len].ready_ns);
    }
    pub fn consume(self: *State, cost: usize) void {
        std.debug.assert(self.count > 0);
        self.head = (self.head + 1) % self.entries.len;
        self.count -= 1;
        self.sent += 1;
        self.charged_bytes += cost;
    }
};
