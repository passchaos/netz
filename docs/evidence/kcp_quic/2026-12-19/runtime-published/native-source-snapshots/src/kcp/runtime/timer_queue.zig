//! Bounded indexed deadlines: one entry per owner, no stale retry records.
const std = @import("std");
pub const Node = struct {
    id: u64,
    at: u64 = std.math.maxInt(u64),
    index: usize = std.math.maxInt(usize),
};
pub const Queue = struct {
    storage: []*Node,
    len: usize = 0,
    pub fn init(allocator: std.mem.Allocator, capacity: usize) !Queue {
        return .{ .storage = try allocator.alloc(*Node, capacity) };
    }
    pub fn deinit(self: *Queue, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
        self.* = undefined;
    }
    pub fn first(self: *const Queue) ?*Node {
        return if (self.len == 0) null else self.storage[0];
    }
    fn swap(self: *Queue, a: usize, b: usize) void {
        std.mem.swap(*Node, &self.storage[a], &self.storage[b]);
        self.storage[a].index = a;
        self.storage[b].index = b;
    }
    fn up(self: *Queue, start: usize) void {
        var i = start;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (self.storage[parent].at <= self.storage[i].at) break;
            self.swap(parent, i);
            i = parent;
        }
    }
    fn down(self: *Queue, start: usize) void {
        var i = start;
        while (i * 2 + 1 < self.len) {
            var child = i * 2 + 1;
            if (child + 1 < self.len and self.storage[child + 1].at < self.storage[child].at) child += 1;
            if (self.storage[i].at <= self.storage[child].at) break;
            self.swap(child, i);
            i = child;
        }
    }
    pub fn remove(self: *Queue, node: *Node) void {
        const i = node.index;
        if (i == std.math.maxInt(usize)) return;
        std.debug.assert(i < self.len and self.storage[i] == node);
        self.len -= 1;
        node.index = std.math.maxInt(usize);
        if (i == self.len) return;
        self.storage[i] = self.storage[self.len];
        self.storage[i].index = i;
        if (i > 0 and self.storage[i].at < self.storage[(i - 1) / 2].at) self.up(i) else self.down(i);
    }
    pub fn set(self: *Queue, node: *Node, at: u64) void {
        const old = node.at;
        node.at = at;
        if (at == std.math.maxInt(u64)) return self.remove(node);
        if (node.index == std.math.maxInt(usize)) {
            std.debug.assert(self.len < self.storage.len);
            node.index = self.len;
            self.storage[self.len] = node;
            self.len += 1;
            self.up(node.index);
        } else if (at < old) self.up(node.index) else if (at > old) self.down(node.index);
    }
    pub fn popDue(self: *Queue, now: u64) ?*Node {
        const node = self.first() orelse return null;
        if (node.at > now) return null;
        self.remove(node);
        return node;
    }
};

test "indexed timers match independent deadlines through reschedule removal and reuse" {
    var q = try Queue.init(std.testing.allocator, 256);
    defer q.deinit(std.testing.allocator);
    var nodes: [256]Node = undefined;
    var expected: [256]?u64 = @splat(null);
    for (&nodes, 0..) |*node, id| node.* = .{ .id = id };
    var random = std.Random.DefaultPrng.init(71394);
    const rng = random.random();
    for (0..20000) |_| {
        const id = rng.uintLessThan(usize, nodes.len);
        if (rng.boolean()) {
            const at = rng.uintLessThan(u64, 100000);
            q.set(&nodes[id], at);
            expected[id] = at;
        } else {
            q.remove(&nodes[id]);
            expected[id] = null;
        }
        var minimum: ?u64 = null;
        var count: usize = 0;
        for (expected) |entry| if (entry) |at| {
            count += 1;
            minimum = @min(minimum orelse at, at);
        };
        try std.testing.expectEqual(count, q.len);
        try std.testing.expectEqual(minimum, if (q.first()) |node| node.at else null);
        for (q.storage[0..q.len], 0..) |node, index| try std.testing.expectEqual(index, node.index);
    }
    while (q.popDue(std.math.maxInt(u64))) |node| expected[@intCast(node.id)] = null;
    for (expected) |entry| try std.testing.expect(entry == null);
}

test "timers do not fire early and suspended owners occupy no slot" {
    var q = try Queue.init(std.testing.allocator, 1);
    defer q.deinit(std.testing.allocator);
    var node: Node = .{ .id = 42 };
    q.set(&node, 100);
    try std.testing.expect(q.popDue(99) == null);
    q.set(&node, 200);
    try std.testing.expect(q.popDue(100) == null);
    q.set(&node, std.math.maxInt(u64));
    try std.testing.expectEqual(@as(usize, 0), q.len);
    q.set(&node, 150);
    try std.testing.expectEqual(&node, q.popDue(150).?);
}
