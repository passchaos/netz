//! Receive-owner staging. Undispatched kernel packets remain owned by the endpoint.
const std = @import("std");
const types = @import("types.zig");
const readers = @import("reader_pool.zig");
pub const Stage = struct {
    buffers: [types.max_batch][]u8 = undefined,
    messages: [types.max_batch]std.Io.net.IncomingMessage = undefined,
    controls: [types.max_batch][64]u8 align(8) = undefined,
    sources: [types.max_batch]?types.Source = undefined,
    capacity: usize,
    count: usize = 0,
    cursor: usize = 0,
    failure: ?anyerror = null,
    should_yield: bool = false,
    pool: readers.Pool = .{},
    wait: ?*@import("../socket_wait.zig").WaitState = null,
    extra: struct {
        buffer: []u8 = undefined,
        message: std.Io.net.IncomingMessage = undefined,
        source: ?types.Source = undefined,
    } = .{},
    pub fn init(data: []u8, stride: usize, count: usize) Stage {
        std.debug.assert(count > 1 and count <= types.max_batch and data.len >= count * stride);
        return initBuffers(data, stride, count);
    }
    pub fn initPool(data: []u8, stride: usize, count: usize, read_limit: usize) Stage {
        std.debug.assert(count >= 3 and count <= readers.max_slots and count > read_limit and read_limit > 0 and read_limit <= types.max_batch);
        var self = initBuffers(data, stride, count);
        self.pool = .{ .enabled = true, .read_limit = read_limit };
        return self;
    }
    fn initBuffers(data: []u8, stride: usize, count: usize) Stage {
        std.debug.assert(data.len >= count * stride);
        var self: Stage = .{ .capacity = count };
        for (self.buffers[0..@min(count, types.max_batch)], 0..) |*buffer_slice, i| buffer_slice.* = data[i * stride ..][0..stride];
        if (count > types.max_batch) self.extra.buffer = data[types.max_batch * stride ..][0..stride];
        return self;
    }
    pub fn buffer(self: *Stage, slot: usize) []u8 {
        std.debug.assert(slot < self.capacity);
        return if (slot == types.max_batch) self.extra.buffer else self.buffers[slot];
    }
    pub fn message(self: *Stage, slot: usize) *std.Io.net.IncomingMessage {
        std.debug.assert(slot < self.capacity);
        return if (slot == types.max_batch) &self.extra.message else &self.messages[slot];
    }
    pub fn localSource(self: *Stage, slot: usize) ?types.Source {
        std.debug.assert(slot < self.capacity);
        return if (slot == types.max_batch) self.extra.source else self.sources[slot];
    }
    pub fn save(self: *Stage, slot: usize, packet: std.Io.net.IncomingMessage, local: ?types.Source) void {
        self.message(slot).* = packet;
        if (slot == types.max_batch) self.extra.source = local else self.sources[slot] = local;
    }
    pub fn pending(self: *const Stage) bool {
        if (self.pool.enabled) return self.pool.count > 0;
        return self.cursor < self.count;
    }
    pub fn clear(self: *Stage) void {
        std.debug.assert(!self.pending());
        self.count = 0;
        self.cursor = 0;
        self.should_yield = false;
        self.pool.clear();
    }
};
