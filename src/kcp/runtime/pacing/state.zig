//! Bounded owned plaintext and two rate budgets: reservation and actual send.
const std = @import("std");
const Bucket = @import("../rates/bucket.zig").Bucket;
const Config = @import("config.zig").Config;
const Kind = @import("../../crypto/wire.zig").Kind;
const Source = @import("../source_info.zig").Info;
pub const Entry = struct { len: u16, cost: u32, ready_ns: u64, admitted_rate: u64, kind: Kind, source: ?Source, offset: u32 };
const initial_slots = 4;
const initial_bytes = 256;
pub const State = struct {
    config: Config,
    plan: Bucket,
    actual: Bucket,
    allocator: std.mem.Allocator,
    /// Lazily allocated compact plaintext storage; empty while nothing queues.
    bytes: []u8 = &.{},
    /// Lazily grown FIFO entry ring; length is capacity.
    entries: []Entry = &.{},
    stride: usize,
    head: usize = 0,
    count: usize = 0,
    bytes_head: usize = 0,
    bytes_end: usize = 0,
    blocked_ns: u64 = 0,
    draining: bool = false,
    waiting_key: bool = false,
    sent: u64 = 0,
    charged_bytes: u64 = 0,
    peak: usize = 0,
    timer: @import("../timer_queue.zig").Node = .{ .id = 0 },
    /// Direct output has not diverged the actual-send budget from the
    /// reservation budget; plan is the single source of truth while true.
    mirrored: bool = true,
    reserved_slots: usize = 1,
    reservation_required: u128 = 0,
    rate_cached: bool = false,
    rate_window: u32 = 0,
    rate_fec_data: u32 = 0,
    rate_fec_parity: u32 = 0,
    rate_rtt_ns: u64 = 0,
    rate_limit: u64 = 0,
    rate_mtu: usize = 0,

    pub fn init(a: std.mem.Allocator, config: Config, mtu: usize, initial_rate: u64, now: u64) !State {
        const bucket = try Bucket.init(.{ .bytes_per_second = initial_rate, .burst_bytes = mtu * config.burst_packets }, now);
        return .{ .config = config, .plan = bucket, .actual = bucket, .allocator = a, .stride = mtu, .reservation_required = @as(u128, mtu) * std.time.ns_per_s };
    }
    pub fn deinit(self: *State) void {
        if (self.entries.len > 0) self.allocator.free(self.entries);
        if (self.bytes.len > 0) self.allocator.free(self.bytes);
        self.entries = &.{};
        self.bytes = &.{};
    }
    pub fn rate(self: *State, value: u64, now: u64) void {
        // Credit the elapsed interval at its original rate before changing
        // either budget. Future reservation clocks must not move backward.
        _ = self.plan.peek(0, now);
        if (self.mirrored) {
            self.actual.credits = self.plan.credits;
            self.actual.last_ns = self.plan.last_ns;
        } else {
            _ = self.actual.peek(0, now);
        }
        self.plan.config.bytes_per_second = value;
        // Finish the bounded reservations already granted before a window/RTT
        // change. Slowing that queue inflates ACK RTT and feeds back into a
        // still lower rate. New PUSH admission continues at the current rate.
        const granted = if (self.count == 0) 0 else self.entries[self.head].admitted_rate;
        self.actual.config.bytes_per_second = @max(value, granted);
    }
    pub fn permit(self: *State, slots: usize, now: u64, delay_ns: u64) bool {
        if (slots > @as(usize, self.config.queue_packets) - self.count) {
            self.blocked_ns = if (self.count > 0) @max(now +| 1, self.entries[self.head].ready_ns) else now +| std.time.ns_per_ms;
            return false;
        }
        const decision = self.plan.peek(slots * self.stride, now);
        if (self.mirrored) {
            self.actual.credits = self.plan.credits;
            self.actual.last_ns = self.plan.last_ns;
        }
        const at = decision.ready_ns orelse now;
        if (at > now +| delay_ns) {
            self.blocked_ns = @max(now +| 1, at -| delay_ns);
            return false;
        }
        self.blocked_ns = 0;
        return true;
    }
    fn shiftOffsets(self: *State, delta: usize) void {
        const amount: u32 = @intCast(delta);
        for (0..self.count) |i| {
            const entry = &self.entries[(self.head + i) % self.entries.len];
            entry.offset -= amount;
        }
    }
    fn ensureEntries(self: *State) !void {
        if (self.count < self.entries.len) return;
        const wanted = self.count + 1;
        const capacity = @min(@as(usize, self.config.queue_packets), @max(wanted, @max(initial_slots, if (self.entries.len > 0) self.entries.len * 2 else 0)));
        const fresh = try self.allocator.alloc(Entry, capacity);
        for (0..self.count) |i| fresh[i] = self.entries[(self.head + i) % self.entries.len];
        if (self.entries.len > 0) self.allocator.free(self.entries);
        self.entries = fresh;
        self.head = 0;
    }
    fn ensureBytes(self: *State, needed: usize) !void {
        if (self.bytes.len - self.bytes_end >= needed) return;
        if (self.bytes_head > 0) {
            const live = self.bytes_end - self.bytes_head;
            if (live > 0) std.mem.copyForwards(u8, self.bytes[0..live], self.bytes[self.bytes_head..self.bytes_end]);
            self.shiftOffsets(self.bytes_head);
            self.bytes_head = 0;
            self.bytes_end = live;
            if (self.bytes.len - self.bytes_end >= needed) return;
        }
        const live = self.bytes_end;
        const required = std.math.add(usize, live, needed) catch return error.OutOfMemory;
        const maximum = std.math.mul(usize, @as(usize, self.config.queue_packets), self.stride) catch std.math.maxInt(usize);
        if (required > maximum) return error.MessageOversize;
        var capacity: usize = if (self.bytes.len == 0) @max(needed, initial_bytes) else std.math.mul(usize, self.bytes.len, 2) catch maximum;
        capacity = @min(maximum, @max(capacity, required));
        const fresh = try self.allocator.alloc(u8, capacity);
        if (live > 0) @memcpy(fresh[0..live], self.bytes[0..live]);
        if (self.bytes.len > 0) self.allocator.free(self.bytes);
        self.bytes = fresh;
        self.bytes_head = 0;
        self.bytes_end = live;
    }
    /// Reservation check for immediate encrypted output without queue storage.
    pub fn directReady(self: *State, cost: usize, now: u64) bool {
        if (cost > self.plan.config.burst_bytes) return false;
        const decision = self.plan.peek(cost, now);
        if (self.mirrored) {
            self.actual.credits = self.plan.credits;
            self.actual.last_ns = self.plan.last_ns;
            return decision.bytes != 0 and self.plan.last_ns <= now;
        }
        if (decision.bytes == 0 or self.plan.last_ns > now) return false;
        return self.actual.peek(cost, now).bytes != 0;
    }
    /// Direct output charges both budgets at admission; queued drain retains
    /// the post-output clock so a stalled socket cannot release a backlog.
    pub fn commitDirect(self: *State, cost: usize, now_ns: u64) void {
        self.plan.commit(cost);
        if (self.mirrored) {
            const at = @max(self.plan.last_ns, now_ns);
            self.plan.last_ns = at;
            self.actual.credits = self.plan.credits;
            self.actual.last_ns = at;
        } else {
            self.actual.commit(cost);
            self.actual.last_ns = @max(self.actual.last_ns, now_ns);
        }
        self.sent += 1;
        self.charged_bytes += cost;
    }
    pub fn push(self: *State, kind: Kind, bytes: []const u8, source: ?Source, cost: usize, now: u64) !void {
        if (bytes.len > self.stride or cost > self.plan.config.burst_bytes) return error.MessageOversize;
        if (self.count == self.config.queue_packets) return error.PacingDeferred;
        try self.ensureEntries();
        try self.ensureBytes(bytes.len);
        self.mirrored = false;
        const decision = self.plan.peek(cost, now);
        const at = decision.ready_ns orelse @max(now, self.plan.last_ns);
        if (decision.bytes == 0) _ = self.plan.peek(cost, at);
        self.plan.commit(cost);
        const offset = self.bytes_end;
        @memcpy(self.bytes[offset..][0..bytes.len], bytes);
        self.bytes_end += bytes.len;
        const index = (self.head + self.count) % self.entries.len;
        self.entries[index] = .{ .len = @intCast(bytes.len), .cost = @intCast(cost), .ready_ns = at, .admitted_rate = self.plan.config.bytes_per_second, .kind = kind, .source = source, .offset = @intCast(offset) };
        self.count += 1;
        self.peak = @max(self.peak, self.count);
    }
    pub fn earliest(self: *const State, now: u64) u64 {
        if (self.count == 0) return now;
        return @max(now, self.entries[(self.head + self.count - 1) % self.entries.len].ready_ns);
    }
    pub fn consume(self: *State, cost: usize, started_ns: u64) void {
        std.debug.assert(self.count > 0);
        const entry = self.entries[self.head];
        self.bytes_head = @as(usize, entry.offset) + entry.len;
        self.head = (self.head + 1) % self.entries.len;
        self.count -= 1;
        self.sent += 1;
        self.charged_bytes += cost;
        if (self.count == 0) {
            // Virtual reservations may finish before the actual send begins.
            // Settle that wait before merging; the post-send actual clock still
            // excludes time spent blocked in output from the next packet.
            _ = self.plan.peek(0, started_ns);
            // Keep the stricter of both drained budgets and resume the
            // single-bucket direct path without releasing a stalled backlog.
            const credits = @min(self.plan.credits, self.actual.credits);
            const last = @max(self.plan.last_ns, self.actual.last_ns);
            self.plan.credits = credits;
            self.plan.last_ns = last;
            self.actual.credits = credits;
            self.actual.last_ns = last;
            self.actual.config.bytes_per_second = self.plan.config.bytes_per_second;
            self.mirrored = true;
            if (self.entries.len > 0) self.allocator.free(self.entries);
            if (self.bytes.len > 0) self.allocator.free(self.bytes);
            self.entries = &.{};
            self.bytes = &.{};
            self.head = 0;
            self.bytes_head = 0;
            self.bytes_end = 0;
        } else {
            self.actual.config.bytes_per_second = @max(self.plan.config.bytes_per_second, self.entries[self.head].admitted_rate);
        }
    }
};
