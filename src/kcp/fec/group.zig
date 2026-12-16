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
    storage: ?[]u8,
    shards: ?[][]u8,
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
        const storage = try allocator.alloc(u8, n * stride);
        errdefer allocator.free(storage);
        const shards = try allocator.alloc([]u8, n);
        errdefer allocator.free(shards);
        const flags = try allocator.alloc(bool, 2 * n + h.data);
        errdefer allocator.free(flags);
        @memset(flags, false);
        for (shards, 0..) |*s, i| s.* = storage[i * stride ..][0..stride];
        return .{ .allocator = allocator, .id = h.group, .data = h.data, .parity = h.parity, .created_at = now, .stride = stride, .codec = codec, .owns_codec = shared == null, .storage = storage, .shards = shards, .flags = flags, .retained = cost(h.data, h.parity, stride) - (if (shared != null) n * h.data else 0) };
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
    pub fn deinit(self: *Group) void {
        if (self.owns_codec) {
            if (self.codec) |*c| c.deinit();
        }
        if (self.storage) |s| self.allocator.free(s);
        if (self.shards) |s| self.allocator.free(s);
        if (self.flags) |s| self.allocator.free(s);
        self.codec = null;
        self.storage = null;
        self.shards = null;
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
            const previous = self.storage.?[@as(usize, h.index) * self.stride ..];
            const length = if (h.index < self.data) std.mem.readInt(u16, previous[0..2], .little) else self.coding_length;
            if (length != shard.len or !std.mem.eql(u8, previous[0..shard.len], shard)) return error.InvalidFecGroup;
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
            self.real = h.real_data;
            self.coding_length = shard.len;
            for (self.real..self.data) |i| self.present()[i] = true;
        }
        if (self.physical()[h.index]) return;
        const buffer = self.storage.?[@as(usize, h.index) * self.stride ..][0..self.stride];
        @memcpy(buffer[0..shard.len], shard);
        self.shards.?[h.index] = buffer[0..shard.len];
        self.present()[h.index] = true;
        self.physical()[h.index] = true;
    }
    pub fn recover(self: *Group) !void {
        if (self.completed or self.real == 0 or self.coding_length == 0) return;
        var count: usize = 0;
        for (self.present()) |yes| if (yes) {
            count += 1;
        };
        if (count < self.data) return;
        for (self.shards.?, 0..) |*s, i| {
            const buffer = self.storage.?[i * self.stride ..][0..self.coding_length];
            if (i < self.real and self.present()[i] and s.*.len < buffer.len) @memset(buffer[s.*.len..], 0);
            s.* = buffer;
        }
        // Virtual data buffers are read only by actual reconstruction. Fully
        // delivered physical groups compact before recovery and need no zeros.
        for (self.real..self.data) |i| @memset(self.shards.?[i], 0);
        try self.codec.?.reconstructData(self.shards.?, self.present());
        for (0..self.real) |i| _ = try packet.dataPayload(self.shards.?[i]);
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
