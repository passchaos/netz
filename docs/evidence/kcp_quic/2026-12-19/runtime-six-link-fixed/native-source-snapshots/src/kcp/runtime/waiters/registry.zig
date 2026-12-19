//! Hash-indexed stack subscriptions; every mutation runs under endpoint state.
const std = @import("std");
pub const Target = struct {
    id: u64,
    instance: u64,
    fn eql(a: Target, b: Target) bool {
        return a.id == b.id and a.instance == b.instance;
    }
};
pub const Node = struct {
    target: Target = .{ .id = 0, .instance = 0 },
    progress: std.atomic.Value(u32) = .init(0),
    previous: ?*Node = null,
    next: ?*Node = null,
    bucket_previous: ?*Node = null,
    bucket_next: ?*Node = null,
    ready_next: ?*Node = null,
    registered: bool = false,
    queued: bool = false,
    notified: bool = false,
};
pub const Registry = struct {
    buckets: []?*Node = &.{},
    first: ?*Node = null,
    last: ?*Node = null,
    ready_first: ?*Node = null,
    ready_last: ?*Node = null,
    pub fn init(buckets: []?*Node) Registry {
        std.debug.assert(buckets.len > 0 and std.math.isPowerOfTwo(buckets.len));
        @memset(buckets, null);
        return .{ .buckets = buckets };
    }
    fn index(self: *Registry, target: Target) usize {
        return @as(usize, @truncate(target.instance *% 0x9e3779b97f4a7c15)) & (self.buckets.len - 1);
    }
    pub fn insert(self: *Registry, target: Target, node: *Node) void {
        std.debug.assert(!node.registered and !node.queued and !node.notified);
        node.target = target;
        const bucket = &self.buckets[self.index(target)];
        node.bucket_next = bucket.*;
        if (bucket.*) |first| first.bucket_previous = node;
        bucket.* = node;
        node.previous = self.last;
        if (self.last) |last| last.next = node else self.first = node;
        self.last = node;
        node.registered = true;
    }
    pub fn remove(self: *Registry, node: *Node) void {
        if (!node.registered) return;
        std.debug.assert(!node.queued);
        if (node.bucket_previous) |previous| previous.bucket_next = node.bucket_next else self.buckets[self.index(node.target)] = node.bucket_next;
        if (node.bucket_next) |next| next.bucket_previous = node.bucket_previous;
        if (node.previous) |previous| previous.next = node.next else self.first = node.next;
        if (node.next) |next| next.previous = node.previous else self.last = node.previous;
        node.bucket_previous = null;
        node.bucket_next = null;
        node.previous = null;
        node.next = null;
        node.registered = false;
    }
    fn mark(self: *Registry, node: *Node) void {
        if (node.queued or node.notified) return;
        node.queued = true;
        if (self.ready_last) |last| last.ready_next = node else self.ready_first = node;
        self.ready_last = node;
    }
    pub fn changed(self: *Registry, target: Target) void {
        var current = self.buckets[self.index(target)];
        while (current) |node| : (current = node.bucket_next) {
            if (node.target.eql(target)) self.mark(node);
        }
    }
    pub fn contains(self: *Registry, target: Target, word: *const u32) bool {
        var current = self.buckets[self.index(target)];
        while (current) |node| : (current = node.bucket_next) {
            if (node.target.eql(target) and word == &node.progress.raw) return true;
        }
        return false;
    }
    pub fn all(self: *Registry) void {
        var current = self.first;
        while (current) |node| : (current = node.next) self.mark(node);
    }
    pub fn handoff(self: *Registry) void {
        if (self.first) |node| self.mark(node);
    }
    pub fn publish(self: *Registry, io: std.Io) void {
        while (self.ready_first) |node| {
            self.ready_first = node.ready_next;
            node.ready_next = null;
            node.queued = false;
            node.notified = true;
            self.remove(node);
            _ = node.progress.fetchAdd(1, .release);
            io.futexWake(u32, &node.progress.raw, 1);
        }
        self.ready_last = null;
    }
    pub fn detach(self: *Registry, target: Target, io: std.Io) void {
        self.changed(target);
        self.publish(io);
    }
};
test "colliding target buckets isolate instances and publish each subscriber once" {
    var buckets: [1]?*Node = undefined;
    var registry = Registry.init(&buckets);
    const a: Target = .{ .id = 42, .instance = 1 };
    const b: Target = .{ .id = 42, .instance = 2 };
    var nodes: [3]Node = @splat(.{});
    registry.insert(a, &nodes[0]);
    registry.insert(b, &nodes[1]);
    registry.insert(a, &nodes[2]);
    registry.changed(a);
    registry.changed(a);
    try std.testing.expectEqual(@as(u32, 0), nodes[0].progress.load(.acquire));
    registry.publish(std.testing.io);
    try std.testing.expectEqual(@as(u32, 1), nodes[0].progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), nodes[2].progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), nodes[1].progress.load(.acquire));
    try std.testing.expect(registry.first == &nodes[1] and registry.last == &nodes[1]);
    registry.changed(a);
    registry.publish(std.testing.io);
    for (&nodes) |*node| registry.remove(node);
    try std.testing.expect(registry.first == null and buckets[0] == null);
}
test "indexed receive handoff selects one oldest unnotified subscriber" {
    var buckets: [8]?*Node = undefined;
    var registry = Registry.init(&buckets);
    var nodes: [3]Node = @splat(.{});
    for (&nodes, 0..) |*node, i| registry.insert(.{ .id = i, .instance = i + 1 }, node);
    for (&nodes) |*node| {
        registry.handoff();
        registry.publish(std.testing.io);
        try std.testing.expectEqual(@as(u32, 1), node.progress.load(.acquire));
        registry.remove(node);
    }
    try std.testing.expect(registry.first == null and registry.last == null);
}
test "instance detachment never follows peer memory or removes reused wire IDs" {
    var buckets: [1]?*Node = undefined;
    var registry = Registry.init(&buckets);
    const old: Target = .{ .id = 42, .instance = 1 };
    const fresh: Target = .{ .id = 42, .instance = 2 };
    var first: Node = .{};
    var second: Node = .{};
    registry.insert(old, &first);
    registry.detach(old, std.testing.io);
    registry.insert(fresh, &second);
    registry.remove(&first);
    registry.changed(old);
    registry.publish(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), second.progress.load(.acquire));
    try std.testing.expect(registry.contains(fresh, &second.progress.raw));
    registry.all();
    registry.publish(std.testing.io);
    try std.testing.expectEqual(@as(u32, 1), second.progress.load(.acquire));
    try std.testing.expect(registry.first == null and buckets[0] == null);
}
