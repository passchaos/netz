//! Fixed-capacity owned ciphertext ring. Partial sends release only committed prefixes.
const std = @import("std");
const types = @import("types.zig");
pub const Queue = struct {
    const Entry = struct { address: std.Io.net.IpAddress, source: ?types.Source, len: usize };
    data: []u8,
    entries: [types.max_batch]Entry = undefined,
    capacity: usize,
    stride: usize,
    count: usize = 0,
    head: usize = 0,
    pub fn init(allocator: std.mem.Allocator, capacity: usize, mtu: usize) !Queue {
        std.debug.assert(capacity > 1 and capacity <= types.max_batch);
        return .{ .data = try allocator.alloc(u8, capacity * mtu), .capacity = capacity, .stride = mtu };
    }
    pub fn deinit(self: *Queue, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
        self.* = undefined;
    }
    pub fn full(self: *const Queue) bool {
        return self.count == self.capacity;
    }
    pub fn push(self: *Queue, packet: types.Outgoing) !void {
        if (packet.bytes.len > self.stride) return error.MessageOversize;
        if (self.full()) return error.SendQueueFull;
        const index = (self.head + self.count) % self.capacity;
        @memcpy(self.data[index * self.stride ..][0..packet.bytes.len], packet.bytes);
        self.entries[index] = .{ .address = packet.address, .source = packet.source, .len = packet.bytes.len };
        self.count += 1;
    }
    pub fn view(self: *Queue, out: *[types.max_batch]types.Outgoing) []const types.Outgoing {
        for (out[0..self.count], 0..) |*packet, i| {
            const index = (self.head + i) % self.capacity;
            const entry = self.entries[index];
            packet.* = .{ .address = entry.address, .source = entry.source, .bytes = self.data[index * self.stride ..][0..entry.len] };
        }
        return out[0..self.count];
    }
    pub fn consume(self: *Queue, count: usize) void {
        std.debug.assert(count <= self.count);
        self.head = (self.head + count) % self.capacity;
        self.count -= count;
    }
};
test "ciphertext queue owns bytes and preserves partial prefix and wraparound" {
    var queue = try Queue.init(std.testing.allocator, 3, 64);
    defer queue.deinit(std.testing.allocator);
    var bytes: [3]u8 = .{ 1, 2, 3 };
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(1234) };
    try queue.push(.{ .address = address, .bytes = &bytes });
    bytes[0] = 9;
    try queue.push(.{ .address = address, .bytes = "second" });
    try queue.push(.{ .address = address, .bytes = "third" });
    var view: [types.max_batch]types.Outgoing = undefined;
    try std.testing.expectEqual(@as(u8, 1), queue.view(&view)[0].bytes[0]);
    queue.consume(1);
    try queue.push(.{ .address = address, .bytes = "fourth" });
    const packets = queue.view(&view);
    try std.testing.expectEqualStrings("second", packets[0].bytes);
    try std.testing.expectEqualStrings("third", packets[1].bytes);
    try std.testing.expectEqualStrings("fourth", packets[2].bytes);
    try std.testing.expectError(error.SendQueueFull, queue.push(.{ .address = address, .bytes = "extra" }));
    queue.consume(3);
    try std.testing.expectEqual(@as(usize, 0), queue.count);
}
