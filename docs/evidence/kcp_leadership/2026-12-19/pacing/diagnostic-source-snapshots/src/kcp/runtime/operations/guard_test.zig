const std = @import("std");
const support = @import("../rates/test_support.zig");
const operations = @import("mod.zig");

test "an unused first state guard releases both lock and direction" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    const deadline = @import("../types.zig").deadline(io, .fromSeconds(1));
    {
        var first = try operations.acquire(&connection, .read, deadline);
        defer operations.release(&connection, .read);
        defer first.unlock();
    }
    try std.testing.expect(!p.read_busy);
    var next = try operations.acquire(&connection, .write, deadline);
    defer operations.release(&connection, .write);
    defer next.unlock();
    const guard = try operations.next(&next, &connection, deadline);
    guard.unlock();
    try std.testing.expect(!next.active);
    try std.testing.expect(p.write_busy);
}
