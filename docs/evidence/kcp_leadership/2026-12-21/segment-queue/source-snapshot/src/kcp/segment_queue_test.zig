//! Ordering, allocation-failure preservation and storage reuse of live prefixes.
const std = @import("std");
const Queue = @import("segment_queue.zig").Queue(u32);

test "segment queue preserves order through prefix removal insert and reuse" {
    var queue: Queue = .empty;
    defer queue.deinit(std.testing.allocator);
    for (0..16) |i| try queue.append(std.testing.allocator, @intCast(i));
    queue.removePrefix(7);
    try queue.insert(std.testing.allocator, 0, 99);
    try std.testing.expectEqual(@as(u32, 10), queue.orderedRemove(4));
    try std.testing.expectEqualSlices(u32, &.{ 99, 7, 8, 9, 11, 12, 13, 14, 15 }, queue.items);
    queue.clearRetainingCapacity();
    try queue.append(std.testing.allocator, 42);
    try std.testing.expectEqualSlices(u32, &.{42}, queue.items);
}

test "segment queue reuses a sliding window without further allocations" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var queue: Queue = .empty;
    defer queue.deinit(failing.allocator());
    try queue.ensureTotalCapacity(failing.allocator(), 512);
    for (0..256) |i| queue.appendAssumeCapacity(@intCast(i));
    failing.fail_index = failing.alloc_index;
    for (256..4096) |i| {
        try std.testing.expectEqual(@as(u32, @intCast(i - 256)), queue.items[0]);
        queue.removePrefix(1);
        try queue.append(failing.allocator(), @intCast(i));
    }
    for (queue.items, 3840..) |value, expected| try std.testing.expectEqual(@as(u32, @intCast(expected)), value);
}

test "segment queue growth failure preserves its live slice and ownership" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var queue: Queue = .empty;
    defer queue.deinit(failing.allocator());
    try queue.ensureTotalCapacity(failing.allocator(), 8);
    for (0..8) |i| queue.appendAssumeCapacity(@intCast(i));
    queue.removePrefix(1);
    const address = queue.items.ptr;
    const capacity = queue.capacity;
    const head = queue.head;
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, queue.ensureTotalCapacity(failing.allocator(), 64));
    try std.testing.expectEqual(address, queue.items.ptr);
    try std.testing.expectEqual(capacity, queue.capacity);
    try std.testing.expectEqual(head, queue.head);
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 3, 4, 5, 6, 7 }, queue.items);
}

test "segment queue agrees with an independent list under mixed operations" {
    var queue: Queue = .empty;
    defer queue.deinit(std.testing.allocator);
    var reference: std.ArrayList(u32) = .empty;
    defer reference.deinit(std.testing.allocator);
    var random = std.Random.DefaultPrng.init(91917);
    for (0..4096) |i| {
        const rng = random.random();
        if (reference.items.len == 0 or rng.boolean()) {
            const index = rng.intRangeAtMost(usize, 0, reference.items.len);
            try reference.insert(std.testing.allocator, index, @intCast(i));
            try queue.insert(std.testing.allocator, index, @intCast(i));
        } else if (rng.boolean()) {
            const count = rng.intRangeAtMost(usize, 1, reference.items.len);
            @memmove(reference.items[0 .. reference.items.len - count], reference.items[count..]);
            reference.items.len -= count;
            queue.removePrefix(count);
        } else {
            const index = rng.intRangeLessThan(usize, 0, reference.items.len);
            try std.testing.expectEqual(reference.orderedRemove(index), queue.orderedRemove(index));
        }
        try std.testing.expectEqualSlices(u32, reference.items, queue.items);
    }
}
