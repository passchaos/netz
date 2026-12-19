//! Bounded, expiring FEC recovery. Input must already be peer-authenticated.
const std = @import("std");
const packet = @import("packet.zig");
const Group = @import("group.zig").Group;
const Codec = @import("codec.zig").Codec;
pub const Delivery = struct { context: ?*anyopaque = null, receive: *const fn (?*anyopaque, []const u8, bool) anyerror!void };
pub const Config = struct {
    max_payload: u16 = 1280,
    max_shards: u16 = 32,
    max_groups: usize = 8,
    max_retained_bytes: usize = 1 << 20,
    max_age_ms: u32 = 100,
    max_group_distance: u32 = 128,
    fn validate(self: Config) !void {
        if (self.max_payload == 0 or self.max_payload > 65507 - packet.overhead or self.max_shards < 2 or self.max_shards > 256 or self.max_groups == 0 or self.max_groups > 1024 or self.max_age_ms == 0 or self.max_age_ms > 60000 or self.max_group_distance == 0 or self.max_group_distance > 0x7fffffff or self.max_retained_bytes < Group.cost(self.max_shards - 1, 1, @as(usize, self.max_payload) + 2)) return error.InvalidFecConfig;
    }
};
pub const Stats = struct { deliveries: u64 = 0, recovered: u64 = 0, duplicates: u64 = 0, expired_groups: u64 = 0, evicted_groups: u64 = 0, completed_groups: u64 = 0, late_packets: u64 = 0 };
pub const Decoder = struct {
    allocator: std.mem.Allocator,
    config: Config,
    groups: std.ArrayList(Group) = .empty,
    retained_bytes: usize = 0,
    newest: ?u32 = null,
    stats: Stats = .{},
    shared_codec: ?Codec = null,
    pub fn init(allocator: std.mem.Allocator, config: Config) !Decoder {
        try config.validate();
        return .{ .allocator = allocator, .config = config };
    }
    /// A fixed profile avoids rebuilding generators per group. Its immutable
    /// generator must outlive this decoder; mismatched packet profiles reject
    /// before allocating a group or invoking application delivery.
    pub fn initShared(allocator: std.mem.Allocator, config: Config, codec: Codec) !Decoder {
        if (codec.total() > config.max_shards) return error.InvalidFecConfig;
        var self = try init(allocator, config);
        self.shared_codec = codec;
        return self;
    }
    pub fn deinit(self: *Decoder) void {
        for (self.groups.items) |*g| g.deinit();
        self.groups.deinit(self.allocator);
        self.* = undefined;
    }
    fn remove(self: *Decoder, index: usize) void {
        const bytes = self.groups.items[index].retained;
        self.groups.items[index].deinit();
        self.retained_bytes -= bytes;
        _ = self.groups.orderedRemove(index);
    }
    pub fn expire(self: *Decoder, now: u32) void {
        var i: usize = 0;
        while (i < self.groups.items.len) {
            if (packet.diff(now, self.groups.items[i].created_at) >= self.config.max_age_ms) {
                self.remove(i);
                self.stats.expired_groups += 1;
            } else i += 1;
        }
    }
    pub fn check(self: *const Decoder, now: u32) ?u32 {
        var next: ?u32 = null;
        for (self.groups.items) |g| {
            const due = g.created_at +% self.config.max_age_ms;
            if (packet.diff(now, due) >= 0) return now;
            if (next == null or packet.diff(due, next.?) < 0) next = due;
        }
        return next;
    }
    fn deliver(self: *Decoder, g: *Group, delivery: Delivery) !void {
        if (g.completed) return;
        const real = if (g.real == 0) g.data else g.real;
        for (0..real) |i| {
            if (!g.present()[i] or g.delivered()[i]) continue;
            const bytes = try packet.dataPayload(g.shardBytes(i));
            const recovered = !g.physical()[i];
            try delivery.receive(delivery.context, bytes, recovered);
            g.delivered()[i] = true;
            self.stats.deliveries += 1;
            if (recovered) self.stats.recovered += 1;
        }
        if (g.allDelivered()) {
            const bytes = g.retained;
            g.compact();
            self.retained_bytes -= bytes;
            self.stats.completed_groups += 1;
        }
    }
    /// Copies shards before invoking borrowed delivery callbacks. Callbacks
    /// must consume/copy and must not re-enter this decoder. Duplicate suppression
    /// lasts while a group/tombstone is cached; KCP handles later ARQ duplicates.
    pub fn push(self: *Decoder, frame: []const u8, now: u32, delivery: Delivery) !usize {
        const h = try packet.Header.decode(frame);
        if (self.shared_codec) |c| if (h.data != c.data_shards or h.parity != c.parity_shards) return error.InvalidFecPacket;
        const shard = frame[packet.header_size..];
        if (@as(u16, h.data) + h.parity > self.config.max_shards or shard.len > @as(usize, self.config.max_payload) + 2) return error.InvalidFecPacket;
        if (h.index < h.data) {
            const data = try packet.dataPayload(shard);
            if (data.len + 2 != shard.len) return error.InvalidFecPacket;
        }
        self.expire(now);
        if (self.newest) |latest| {
            if (packet.diff(h.group, latest) < -@as(i32, @intCast(self.config.max_group_distance))) {
                self.stats.late_packets += 1;
                if (h.index < h.data) {
                    try delivery.receive(delivery.context, try packet.dataPayload(shard), false);
                    self.stats.deliveries += 1;
                    return 1;
                }
                return 0;
            }
        }
        var found: ?usize = null;
        for (self.groups.items, 0..) |g, i| {
            if (g.id == h.group) {
                found = i;
                break;
            }
        }
        var created = false;
        if (found == null) {
            var fresh = try Group.initShared(self.allocator, h, @as(usize, self.config.max_payload) + 2, now, self.shared_codec);
            errdefer fresh.deinit();
            // Store the first shard before evicting cached groups or inserting
            // the entry, so allocation and validation failures preserve them.
            try fresh.store(h, shard);
            while (self.groups.items.len >= self.config.max_groups or self.retained_bytes + fresh.retained > self.config.max_retained_bytes) {
                var victim: usize = 0;
                for (self.groups.items, 0..) |g, i| {
                    if (g.completed) {
                        victim = i;
                        break;
                    }
                }
                self.remove(victim);
                self.stats.evicted_groups += 1;
            }
            try self.groups.ensureUnusedCapacity(self.allocator, 1);
            self.retained_bytes += fresh.retained;
            self.groups.appendAssumeCapacity(fresh);
            found = self.groups.items.len - 1;
            if (self.newest == null or packet.diff(h.group, self.newest.?) > 0) self.newest = h.group;
            created = true;
        }
        const index = found.?;
        const g = &self.groups.items[index];
        if (h.data != g.data or h.parity != g.parity) return error.InvalidFecGroup;
        const duplicate = if (created) false else g.completed or g.physical()[h.index];
        if (!created) try g.store(h, shard);
        if (duplicate) self.stats.duplicates += 1;
        const before = self.stats.deliveries;
        // Prompt physical data delivery cannot depend on decode allocation.
        try self.deliver(g, delivery);
        if (!g.completed) {
            g.recover() catch |err| {
                if (err != error.OutOfMemory) self.remove(index);
                return err;
            };
            try self.deliver(g, delivery);
        }
        return @intCast(self.stats.deliveries - before);
    }
    pub fn drain(self: *Decoder, delivery: Delivery) !void {
        for (self.groups.items) |*g| {
            if (g.completed) continue;
            try self.deliver(g, delivery);
            if (!g.completed) {
                try g.recover();
                try self.deliver(g, delivery);
            }
        }
    }
};
