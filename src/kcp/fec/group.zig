//! One bounded FEC group; complete groups retain only a deduplication tombstone.
const std = @import("std");
const Codec = @import("codec.zig").Codec;
const packet = @import("packet.zig");
pub const Group = struct {
    allocator: std.mem.Allocator,
    id: u32,
    data: u8,
    parity: u8,
    created_at: u32,
    stride: usize,
    codec: ?Codec,
    owns_codec: bool = true,
    /// Compact storage for received shards; parity/recovery builds equal-size
    /// views without allocating an unused full shard matrix.
    data_bytes: ?[]u8 = null,
    data_used: usize = 0,
    offsets: ?[]usize,
    lengths: ?[]u32,
    flags: ?[]bool,
    real: u8 = 0,
    maximum_data_length: usize = 0,
    coding_length: usize = 0,
    retained: usize,
    completed: bool = false,
    pub fn cost(data: usize, parity: usize, stride: usize) usize {
        const n = data + parity;
        return n * stride + n * data + n * @sizeOf([]u8) + 2 * n + data;
    }
    pub fn init(allocator: std.mem.Allocator, h: packet.Header, stride: usize, now: u32) !Group {
        return initShared(allocator, h, stride, now, null);
    }
    pub fn initShared(allocator: std.mem.Allocator, h: packet.Header, stride: usize, now: u32, shared: ?Codec) !Group {
        if (shared) |c| if (c.data_shards != h.data or c.parity_shards != h.parity) return error.InvalidFecPacket;
        var codec = shared orelse try Codec.init(allocator, h.data, h.parity);
        errdefer if (shared == null) codec.deinit();
        const n = codec.total();
        const offsets = try allocator.alloc(usize, n);
        errdefer allocator.free(offsets);
        @memset(offsets, 0);
        const lengths = try allocator.alloc(u32, n);
        errdefer allocator.free(lengths);
        @memset(lengths, 0);
        const flags = try allocator.alloc(bool, 2 * n + h.data);
        errdefer allocator.free(flags);
        @memset(flags, false);
        return .{ .allocator = allocator, .id = h.group, .data = h.data, .parity = h.parity, .created_at = now, .stride = stride, .codec = codec, .owns_codec = shared == null, .offsets = offsets, .lengths = lengths, .flags = flags, .retained = cost(h.data, h.parity, stride) - (if (shared != null) n * h.data else 0) };
    }
    pub fn present(self: *Group) []bool {
        return self.flags.?[0 .. @as(usize, self.data) + self.parity];
    }
    pub fn physical(self: *Group) []bool {
        const n = @as(usize, self.data) + self.parity;
        return self.flags.?[n .. 2 * n];
    }
    pub fn delivered(self: *Group) []bool {
        const n = @as(usize, self.data) + self.parity;
        return self.flags.?[2 * n ..];
    }
    fn shardMut(self: *Group, index: usize) []u8 {
        const length = self.lengths.?[index];
        if (length == 0) return &.{};
        const offset = self.offsets.?[index];
        return self.data_bytes.?[offset..][0..length];
    }
    pub fn shardBytes(self: *const Group, index: usize) []const u8 {
        const length = self.lengths.?[index];
        if (length == 0) return &.{};
        const offset = self.offsets.?[index];
        return self.data_bytes.?[offset..][0..length];
    }
    fn roundedCapacity(value: usize, maximum: usize) usize {
        const rounded = (value + 1023) & ~@as(usize, 1023);
        return @min(maximum, @max(rounded, value));
    }
    fn ensureCapacity(self: *Group, needed: usize, hint: usize) !void {
        const current = if (self.data_bytes) |bytes| bytes.len else 0;
        if (current >= needed) return;
        const maximum = @as(usize, self.stride) * (@as(usize, self.data) + self.parity);
        const capacity = roundedCapacity(@max(needed, hint), maximum);
        const fresh = try self.allocator.alloc(u8, capacity);
        errdefer self.allocator.free(fresh);
        if (self.data_bytes) |old| {
            @memcpy(fresh[0..self.data_used], old[0..self.data_used]);
            self.allocator.free(old);
        }
        self.data_bytes = fresh;
    }
    pub fn deinit(self: *Group) void {
        if (self.owns_codec) {
            if (self.codec) |*c| c.deinit();
        }
        if (self.data_bytes) |bytes| self.allocator.free(bytes);
        if (self.offsets) |offsets| self.allocator.free(offsets);
        if (self.lengths) |lengths| self.allocator.free(lengths);
        if (self.flags) |s| self.allocator.free(s);
        self.codec = null;
        self.data_bytes = null;
        self.offsets = null;
        self.lengths = null;
        self.flags = null;
        self.retained = 0;
    }
    pub fn store(self: *Group, h: packet.Header, shard: []const u8) !void {
        if (h.data != self.data or h.parity != self.parity) return error.InvalidFecGroup;
        if (self.completed) {
            if ((h.index >= h.data and h.real_data != self.real) or (h.index < h.data and h.index >= self.real)) return error.InvalidFecGroup;
            return;
        }
        if (shard.len > self.stride) return error.InvalidFecPacket;
        if (self.physical()[h.index]) {
            const previous = self.shardBytes(h.index);
            if (previous.len != shard.len or !std.mem.eql(u8, previous, shard)) return error.InvalidFecGroup;
            return;
        }
        if (h.index < self.data) {
            const payload = try packet.dataPayload(shard);
            if (payload.len + 2 != shard.len) return error.InvalidFecPacket;
            if ((self.real > 0 and h.index >= self.real) or (self.coding_length > 0 and shard.len > self.coding_length)) return error.InvalidFecGroup;
            self.maximum_data_length = @max(self.maximum_data_length, shard.len);
        } else {
            if ((self.real > 0 and self.real != h.real_data) or (self.coding_length > 0 and self.coding_length != shard.len) or shard.len < self.maximum_data_length) return error.InvalidFecGroup;
            for (h.real_data..self.data) |i| if (self.physical()[i]) return error.InvalidFecGroup;
            var all_delivered = true;
            for (0..h.real_data) |i| {
                if (!self.present()[i] or !self.delivered()[i]) {
                    all_delivered = false;
                    break;
                }
            }
            self.real = h.real_data;
            self.coding_length = shard.len;
            if (all_delivered) return;
            for (self.real..self.data) |i| self.present()[i] = true;
        }
        if (self.physical()[h.index]) return;
        const total = @as(usize, self.data) + self.parity;
        const maximum = @as(usize, self.stride) * total;
        const slots: usize = if (h.index < self.data) self.data else total;
        const hint = @min(maximum, (shard.len + 32) * slots);
        try self.ensureCapacity(self.data_used + shard.len, hint);
        const offset = self.data_used;
        @memcpy(self.data_bytes.?[offset..][0..shard.len], shard);
        self.offsets.?[h.index] = offset;
        self.lengths.?[h.index] = @intCast(shard.len);
        self.data_used += shard.len;
        self.present()[h.index] = true;
        self.physical()[h.index] = true;
    }
    pub fn recover(self: *Group) !void {
        if (self.completed or self.real == 0 or self.coding_length == 0) return;
        const n = @as(usize, self.data) + self.parity;
        var count: usize = 0;
        for (self.present()) |yes| if (yes) {
            count += 1;
        };
        if (count < self.data) return;
        const length = self.coding_length;
        const allocator = self.allocator;
        var views: [256][]u8 = undefined;
        var temps: [256][]u8 = undefined;
        var temp_count: usize = 0;
        defer for (temps[0..temp_count]) |bytes| allocator.free(bytes);
        var reserved: [256]usize = undefined;
        var reserved_count: usize = 0;
        var committed = false;
        defer if (!committed) {
            for (reserved[0..reserved_count]) |index| {
                self.offsets.?[index] = 0;
                self.lengths.?[index] = 0;
            }
            self.data_used -= reserved_count * length;
        };
        var missing: usize = 0;
        for (self.present()[0..self.real]) |yes| if (!yes) {
            missing += 1;
        };
        if (missing > 0) {
            try self.ensureCapacity(self.data_used + missing * length, missing * length);
            for (self.present()[0..self.real], 0..) |yes, i| if (!yes) {
                const offset = self.data_used;
                self.data_used += length;
                self.offsets.?[i] = offset;
                self.lengths.?[i] = @intCast(length);
                reserved[reserved_count] = i;
                reserved_count += 1;
            };
        }
        const zero = try allocator.alloc(u8, length);
        defer allocator.free(zero);
        @memset(zero, 0);
        for (0..n) |i| {
            if (i < self.data) {
                if (i >= self.real) {
                    views[i] = zero;
                } else if (!self.present()[i]) {
                    views[i] = self.shardMut(i);
                } else {
                    const bytes = self.shardMut(i);
                    if (bytes.len == length) {
                        views[i] = bytes;
                    } else if (bytes.len < length) {
                        const padded = try allocator.alloc(u8, length);
                        temps[temp_count] = padded;
                        temp_count += 1;
                        @memcpy(padded[0..bytes.len], bytes);
                        @memset(padded[bytes.len..], 0);
                        views[i] = padded;
                    } else return error.InvalidFecGroup;
                }
            } else if (self.present()[i]) {
                const bytes = self.shardMut(i);
                if (bytes.len != length) return error.InvalidFecGroup;
                views[i] = bytes;
            } else views[i] = zero;
        }
        try self.codec.?.reconstructData(views[0..n], self.present());
        committed = true;
        for (0..self.real) |i| _ = try packet.dataPayload(self.shardBytes(i));
    }
    pub fn allDelivered(self: *Group) bool {
        if (self.completed) return true;
        const real = if (self.real == 0) self.data else self.real;
        for (self.delivered()[0..real]) |yes| if (!yes) return false;
        return true;
    }
    pub fn compact(self: *Group) void {
        if (self.real == 0) self.real = self.data;
        self.deinit();
        self.completed = true;
    }
};
