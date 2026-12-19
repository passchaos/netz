//! Bounded ordered raw slots. Interested packets survive while free slots receive more traffic.
const std = @import("std");
const types = @import("types.zig");
pub const max_slots = types.max_batch + 1;
pub const Pool = struct {
    enabled: bool = false,
    read_limit: usize = 1,
    occupied: u64 = 0,
    interested: u64 = 0,
    instances: [max_slots]u64 = undefined,
    order: [max_slots]u8 = undefined,
    count: usize = 0,
    new_mask: u64 = 0,
    new_count: usize = 0,
    can_dispatch: bool = false,

    pub fn bit(slot: usize) u64 {
        std.debug.assert(slot < max_slots);
        return @as(u64, 1) << @intCast(slot);
    }
    pub fn has(self: *const Pool, slot: usize) bool {
        return self.occupied & bit(slot) != 0;
    }
    pub fn freeSlots(self: *const Pool, capacity: usize, out: *[types.max_batch]usize) []usize {
        var free = ((@as(u64, 1) << @intCast(capacity)) - 1) & ~self.occupied;
        var count: usize = 0;
        while (free != 0 and count < self.read_limit) {
            const slot = @ctz(free);
            out[count] = slot;
            count += 1;
            free &= free - 1;
        }
        return out[0..count];
    }
    pub fn append(self: *Pool, slot: usize) void {
        std.debug.assert(!self.has(slot) and self.count < max_slots);
        self.order[self.count] = @intCast(slot);
        self.count += 1;
        self.occupied |= bit(slot);
        self.instances[slot] = 0;
        self.new_mask |= bit(slot);
        self.new_count += 1;
    }
    pub fn consume(self: *Pool, slot: usize) void {
        std.debug.assert(self.has(slot));
        self.occupied &= ~bit(slot);
        self.interested &= ~bit(slot);
    }
    pub fn mark(self: *Pool, slot: usize, instance: u64) void {
        self.interested |= bit(slot);
        self.instances[slot] = instance;
    }
    pub fn forget(self: *Pool, slot: usize) void {
        self.interested &= ~bit(slot);
    }
    pub fn compact(self: *Pool) void {
        var count: usize = 0;
        for (self.order[0..self.count]) |slot| if (self.has(slot)) {
            self.order[count] = slot;
            count += 1;
        };
        self.count = count;
        std.debug.assert(count == @popCount(self.occupied));
    }
    pub fn dropNewestInterested(self: *Pool) usize {
        var index = self.count;
        while (index > 0) {
            index -= 1;
            const slot = self.order[index];
            if (self.interested & bit(slot) == 0) continue;
            self.consume(slot);
            self.compact();
            return slot;
        }
        unreachable;
    }
    pub fn clearNew(self: *Pool) void {
        self.new_mask = 0;
        self.new_count = 0;
    }
    pub fn clear(self: *Pool) void {
        std.debug.assert(self.count == 0);
        self.occupied = 0;
        self.interested = 0;
        self.can_dispatch = false;
        self.clearNew();
    }
};

test "retained raw payload survives free-slot reuse in arrival order" {
    var pool: Pool = .{ .enabled = true, .read_limit = 2 };
    var storage: [3][4]u8 = undefined;
    var slots: [types.max_batch]usize = undefined;
    const initial = pool.freeSlots(3, &slots);
    @memcpy(&storage[initial[0]], "held");
    @memcpy(&storage[initial[1]], "done");
    for (initial) |slot| pool.append(slot);
    pool.mark(0, 7);
    pool.consume(1);
    pool.compact();
    pool.clearNew();
    const next = pool.freeSlots(3, &slots);
    for (next, [_][]const u8{ "new1", "new2" }) |slot, bytes| {
        @memcpy(&storage[slot], bytes);
        pool.append(slot);
    }
    try std.testing.expectEqualStrings("held", &storage[0]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 2 }, pool.order[0..pool.count]);
    try std.testing.expect(pool.new_mask & Pool.bit(0) == 0);
    for (next) |slot| pool.consume(slot);
    pool.compact();
    try std.testing.expectEqualSlices(u8, &.{0}, pool.order[0..pool.count]);
}

test "full raw storage preserves oldest payloads and recycles one receive slot" {
    var pool: Pool = .{ .enabled = true, .read_limit = types.max_batch };
    var buffers: [max_slots][4]u8 = undefined;
    var indices: [types.max_batch]usize = undefined;
    for (pool.freeSlots(max_slots, &indices)) |slot| {
        std.mem.writeInt(u32, &buffers[slot], @intCast(slot), .little);
        pool.append(slot);
        pool.mark(slot, 42);
    }
    pool.clearNew();
    const last = pool.freeSlots(max_slots, &indices);
    try std.testing.expectEqual(@as(usize, 1), last.len);
    std.mem.writeInt(u32, &buffers[last[0]], @intCast(last[0]), .little);
    pool.append(last[0]);
    pool.mark(last[0], 42);
    try std.testing.expectEqual(@as(usize, max_slots - 1), pool.dropNewestInterested());
    const recycled = pool.freeSlots(max_slots, &indices);
    try std.testing.expectEqual(@as(usize, 1), recycled.len);
    @memcpy(&buffers[recycled[0]], "next");
    pool.clearNew();
    pool.append(recycled[0]);
    for (0..types.max_batch) |slot| try std.testing.expectEqual(@as(u32, @intCast(slot)), std.mem.readInt(u32, &buffers[slot], .little));
    try std.testing.expectEqual(@as(u64, 0), pool.instances[recycled[0]]);
    try std.testing.expectEqualStrings("next", &buffers[pool.order[pool.count - 1]]);
}
