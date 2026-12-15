const std = @import("std");
const builtin = @import("builtin");
const net_runtime = @import("../../runtime.zig");
const runtime = @import("mod.zig");
const Socket = @import("socket.zig").Socket;
const wire = @import("../wire.zig");
const crypto = @import("../crypto/mod.zig");
const psk = [_]u8{0x42} ** 32;
test "expired native receive leaves the ready datagram queued" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var socket = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer socket.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    try sender.send(socket.raw.address, "ready", .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) }));
    var bytes: [16]u8 = undefined;
    var idle: std.Io.Event = .unset;
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    const timed = socket.receiveWake(&bytes, expired, &idle);
    try std.testing.expectEqual(error.Timeout, timed.failure.?);
    try std.testing.expect(timed.packet == null);
    const received = socket.receiveWake(&bytes, .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) }), &idle);
    try std.testing.expectEqualStrings("ready", received.packet.?.data);
}
test "cancelled busy native receive yields after committing packet and releasing state lock" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    _ = try endpoint.impl.create(42, sender.raw.address, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var keys = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .server, .{});
    defer keys.deinit();
    var plain: [wire.overhead + 4]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .push, .window = 256, .length = 4 }).encode(plain[0..wire.overhead]);
    @memcpy(plain[wire.overhead..], "keep");
    var encrypted: [1280]u8 = undefined;
    const packet = try keys.seal(&encrypted, .data, &plain);
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try sender.send(endpoint.address(), packet, until);
    const Probe = struct {
        var owner: *@import("owner.zig").Impl = undefined;
        var unlocked: bool = false;
        var queued: bool = false;
        fn sleep(_: ?*anyopaque, _: std.Io.Timeout) std.Io.Cancelable!void {
            unlocked = owner.state_mutex.tryLock();
            if (unlocked) {
                defer owner.state_mutex.unlock(owner.io);
                if (owner.peers.get(42)) |peer| if (peer.session.peekSize()) |size| {
                    queued = size == 4;
                };
            }
            return error.Canceled;
        }
    };
    Probe.owner = endpoint.impl;
    var table = io.vtable.*;
    table.sleep = Probe.sleep;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    endpoint.impl.socket.fast_received = 63;
    try std.testing.expectError(error.Canceled, endpoint.poll(until));
    try std.testing.expect(Probe.unlocked and Probe.queued);
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    var out: [4]u8 = undefined;
    try std.testing.expectEqual(out.len, try conn.readWithTimeout(&out, .fromSeconds(1)));
    try std.testing.expectEqualStrings("keep", &out);
}
