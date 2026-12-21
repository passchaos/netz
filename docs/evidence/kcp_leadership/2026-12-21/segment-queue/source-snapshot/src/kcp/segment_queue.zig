//! Contiguous live segments with lazy reclamation of a consumed prefix.
const std = @import("std");

pub fn Queue(comptime T: type) type {
    return struct {
        const Self = @This();
        items: []T = &.{},
        /// Capacity available from the live slice's pointer to the allocation end.
        capacity: usize = 0,
        head: usize = 0,

        pub const empty: Self = .{};

        fn allocation(self: *const Self) []T {
            return (self.items.ptr - self.head)[0 .. self.capacity + self.head];
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            if (self.capacity + self.head > 0) allocator.free(self.allocation());
            self.* = .empty;
        }

        fn compact(self: *Self) void {
            if (self.head == 0) return;
            const base = self.allocation();
            @memmove(base[0..self.items.len], self.items);
            self.items = base[0..self.items.len];
            self.capacity = base.len;
            self.head = 0;
        }

        pub fn ensureTotalCapacity(self: *Self, allocator: std.mem.Allocator, minimum: usize) !void {
            if (minimum <= self.capacity) return;
            const total = self.capacity + self.head;
            // Reclaim only a substantial prefix. Compacting a single slot in
            // a full sliding window would restore the original quadratic work.
            if (minimum <= total and self.head >= self.items.len / 2) {
                self.compact();
                return;
            }
            var wanted = @max(total, 8);
            if (wanted <= total) wanted = std.math.add(usize, total, total / 2 + 8) catch minimum;
            while (wanted < minimum) wanted = std.math.add(usize, wanted, wanted / 2 + 8) catch minimum;
            const fresh = try allocator.alloc(T, wanted);
            @memcpy(fresh[0..self.items.len], self.items);
            if (total > 0) allocator.free(self.allocation());
            self.items = fresh[0..self.items.len];
            self.capacity = fresh.len;
            self.head = 0;
        }

        pub fn ensureUnusedCapacity(self: *Self, allocator: std.mem.Allocator, additional: usize) !void {
            const minimum = std.math.add(usize, self.items.len, additional) catch return error.OutOfMemory;
            try self.ensureTotalCapacity(allocator, minimum);
        }

        pub fn appendAssumeCapacity(self: *Self, value: T) void {
            std.debug.assert(self.items.len < self.capacity);
            self.items.len += 1;
            self.items[self.items.len - 1] = value;
        }

        pub fn appendSliceAssumeCapacity(self: *Self, values: []const T) void {
            std.debug.assert(values.len <= self.capacity - self.items.len);
            const start = self.items.len;
            self.items.len += values.len;
            @memcpy(self.items[start..], values);
        }

        pub fn append(self: *Self, allocator: std.mem.Allocator, value: T) !void {
            try self.ensureUnusedCapacity(allocator, 1);
            self.appendAssumeCapacity(value);
        }

        pub fn clearRetainingCapacity(self: *Self) void {
            self.removePrefix(self.items.len);
        }

        pub fn insert(self: *Self, allocator: std.mem.Allocator, index: usize, value: T) !void {
            std.debug.assert(index <= self.items.len);
            try self.ensureUnusedCapacity(allocator, 1);
            const end = self.items.len;
            self.items.len += 1;
            @memmove(self.items[index + 1 ..], self.items[index..end]);
            self.items[index] = value;
        }

        pub fn orderedRemove(self: *Self, index: usize) T {
            std.debug.assert(index < self.items.len);
            const value = self.items[index];
            if (index == 0) {
                self.removePrefix(1);
            } else {
                @memmove(self.items[index .. self.items.len - 1], self.items[index + 1 ..]);
                self.items.len -= 1;
            }
            return value;
        }

        pub fn removePrefix(self: *Self, count: usize) void {
            std.debug.assert(count <= self.items.len);
            if (count == 0) return;
            if (count == self.items.len) {
                const base = self.allocation();
                self.items = base[0..0];
                self.capacity = base.len;
                self.head = 0;
                return;
            }
            self.items = self.items[count..];
            self.capacity -= count;
            self.head += count;
        }
    };
}

test {
    _ = @import("segment_queue_test.zig");
}
