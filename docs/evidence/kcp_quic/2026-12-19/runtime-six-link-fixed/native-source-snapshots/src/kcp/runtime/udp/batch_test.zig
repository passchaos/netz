//! Kernel UDP batching, source routing, and raw-stage deadline/cancellation ownership.
const std = @import("std");
const builtin = @import("builtin");
const net = std.Io.net;
const native = @import("native.zig");
const types = @import("types.zig");
const source = @import("../source_info.zig");
const Socket = @import("../socket.zig").Socket;
const Stage = @import("receive.zig").Stage;
const Backend = @import("../../../runtime.zig").Backend;

test "batch UDP preserves both IP families, empty packets and truncation order" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } }) |local| {
        const receiver = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer receiver.close(io);
        const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer sender.close(io);
        var packets: [4]types.Outgoing = undefined;
        for ([_][]const u8{ "one", "", "too long", "end" }, 0..) |bytes, i| packets[i] = .{ .address = receiver.address, .bytes = bytes };
        try std.testing.expectEqual(@as(usize, 4), try native.send(sender.handle, &packets));
        var storage: [4][4]u8 = undefined;
        var buffers: [4][]u8 = undefined;
        for (&buffers, 0..) |*buffer, i| buffer.* = &storage[i];
        var received: [4]net.IncomingMessage = undefined;
        try std.testing.expectEqual(@as(usize, 4), try native.receive(receiver.handle, &buffers, &received, null));
        try std.testing.expectEqualStrings("one", received[0].data);
        try std.testing.expectEqual(@as(usize, 0), received[1].data.len);
        try std.testing.expectEqualStrings("too ", received[2].data);
        try std.testing.expect(received[2].flags.trunc);
        try std.testing.expectEqualStrings("end", received[3].data);
        for (received) |packet| try std.testing.expect(packet.from.eql(&sender.address));
        try std.testing.expectEqual(@as(usize, 0), try native.receive(receiver.handle, &buffers, &received, null));
    }
}
test "batch send reports committed prefix before an oversized datagram" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const local: net.IpAddress = .{ .ip4 = .loopback(0) };
    const receiver = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer receiver.close(io);
    const sender = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);
    const huge = try std.testing.allocator.alloc(u8, 65508);
    defer std.testing.allocator.free(huge);
    const packets: [3]types.Outgoing = .{ .{ .address = receiver.address, .bytes = "first" }, .{ .address = receiver.address, .bytes = huge }, .{ .address = receiver.address, .bytes = "after" } };
    try std.testing.expectEqual(@as(usize, 1), try native.send(sender.handle, &packets));
    try std.testing.expectError(error.MessageOversize, native.send(sender.handle, packets[1..]));
    var bytes: [16]u8 = undefined;
    try std.testing.expectEqualStrings("first", (try receiver.receive(io, &bytes)).data);
    try std.testing.expectEqual(@as(usize, 1), try native.send(sender.handle, packets[2..]));
    try std.testing.expectEqualStrings("after", (try receiver.receive(io, &bytes)).data);
}
test "wildcard batch preserves each IPv4 reply destination and IPv6 interface" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]net.IpAddress{ .{ .ip4 = .unspecified(0) }, .{ .ip6 = .unspecified(0) } }) |local| {
        const listener = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer listener.close(io);
        try source.enable(listener.handle, local);
        const bind: net.IpAddress = switch (local) {
            .ip4 => .{ .ip4 = .loopback(0) },
            .ip6 => .{ .ip6 = .loopback(0) },
        };
        const client = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer client.close(io);
        const first: net.IpAddress = switch (local) {
            .ip4 => .{ .ip4 = .loopback(listener.address.getPort()) },
            .ip6 => .{ .ip6 = .loopback(listener.address.getPort()) },
        };
        var second = first;
        if (second == .ip4) second.ip4.bytes[3] = 2;
        var packets: [2]types.Outgoing = .{ .{ .address = first, .bytes = "one" }, .{ .address = second, .bytes = "two" } };
        try std.testing.expectEqual(@as(usize, 2), try native.send(client.handle, &packets));
        var storage: [2][64]u8 = undefined;
        var buffers: [2][]u8 = .{ &storage[0], &storage[1] };
        var controls: [2][64]u8 align(8) = undefined;
        var received: [2]net.IncomingMessage = undefined;
        try std.testing.expectEqual(@as(usize, 2), try native.receive(listener.handle, &buffers, &received, &controls));
        const expected: [2]net.IpAddress = .{ first, second };
        for (received, 0..) |packet, i| {
            const info = (try source.parse(packet.control, listener.address.getPort())).?;
            try std.testing.expect(info.address.eql(&expected[i]));
            packets[i] = .{ .address = client.address, .bytes = packet.data, .source = info };
        }
        try std.testing.expectEqual(@as(usize, 2), try native.send(listener.handle, &packets));
        try std.testing.expectEqual(@as(usize, 2), try native.receive(client.handle, &buffers, &received, null));
        for (received, 0..) |packet, i| try std.testing.expect(packet.from.eql(&expected[i]));
    }
}
test "expired and cancelled batch reads retain kernel and staged packets" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try sender.send(receiver.raw.address, "one", deadline);
    try sender.send(receiver.raw.address, "two", deadline);
    var data: [32]u8 = undefined;
    var stage = Stage.init(&data, 8, 4);
    var idle: std.Io.Event = .unset;
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    try std.testing.expect(!receiver.receiveManyWake(&stage, expired, &idle));
    try std.testing.expectEqual(@as(usize, 0), stage.count);
    stage.failure = null;
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqual(@as(usize, 2), stage.count);
    stage.cursor = 1;
    try std.testing.expect(!receiver.receiveManyWake(&stage, expired, &idle));
    try std.testing.expectEqual(@as(usize, 1), stage.cursor);
    const Probe = struct {
        fn cancel(_: ?*anyopaque) std.Io.Cancelable!void {
            return error.Canceled;
        }
    };
    var table = io.vtable.*;
    table.checkCancel = Probe.cancel;
    receiver.io = .{ .userdata = io.userdata, .vtable = &table };
    try std.testing.expect(!receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqual(error.Canceled, stage.failure.?);
    try std.testing.expectEqual(@as(usize, 1), stage.cursor);
    receiver.io = io;
    stage.failure = null;
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqualStrings("two", stage.messages[stage.cursor].data);
}

test "cancelled fair batch yield commits every packet before releasing the state lock" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const runtime = @import("../mod.zig");
    const crypto = @import("../../crypto/mod.zig");
    const wire = @import("../../wire.zig");
    const psk = [_]u8{0x42} ** 32;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const peer = try endpoint.impl.create(42, sender.raw.address, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var keys = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .server, .{});
    defer keys.deinit();
    var encrypted: [32][1280]u8 = undefined;
    var packets: [32]types.Outgoing = undefined;
    for (&packets, 0..) |*packet, i| {
        var data: [wire.overhead + 4]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .window = 256, .sequence = @intCast(i), .length = 4 }).encode(data[0..wire.overhead]);
        @memset(data[wire.overhead..], @intCast(i));
        packet.* = .{ .address = endpoint.address(), .bytes = try keys.seal(&encrypted[i], .data, &data) };
    }
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    var sent: usize = 0;
    while (sent < packets.len) sent += try sender.sendMany(packets[sent..], deadline);
    const Probe = struct {
        var owner: *@import("../owner.zig").Impl = undefined;
        var unlocked: bool = false;
        var committed: bool = false;
        fn sleep(_: ?*anyopaque, _: std.Io.Timeout) std.Io.Cancelable!void {
            unlocked = owner.state_mutex.tryLock();
            if (unlocked) {
                defer owner.state_mutex.unlock(owner.io);
                committed = owner.peers.get(42).?.session.receive_queue.items.len == 32;
            }
            return error.Canceled;
        }
    };
    Probe.owner = endpoint.impl;
    var table = io.vtable.*;
    table.sleep = Probe.sleep;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    endpoint.impl.socket.fast_received = 32;
    try std.testing.expectError(error.Canceled, endpoint.poll(deadline));
    try std.testing.expect(Probe.unlocked and Probe.committed);
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = peer.instance };
    var data: [4]u8 = undefined;
    for (0..32) |i| {
        try std.testing.expectEqual(data.len, try conn.readWithDeadline(&data, deadline));
        for (data) |byte| try std.testing.expectEqual(@as(u8, @intCast(i)), byte);
    }
}

test "failed output retains owned ciphertext and successful retry accounts every packet" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const runtime = @import("../mod.zig");
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = [_]u8{0x42} ** 32 });
    defer endpoint.deinit();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    const queue = endpoint.impl.tx_queue.?;
    try queue.push(.{ .address = receiver.raw.address, .bytes = "pending-one" });
    try queue.push(.{ .address = receiver.raw.address, .bytes = "pending-two" });
    endpoint.impl.operation_deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    try std.testing.expectError(error.Timeout, endpoint.impl.flushOutput());
    try std.testing.expectEqual(@as(usize, 2), queue.count);
    try std.testing.expectEqual(@as(u64, 0), endpoint.stats().sent_datagrams);
    endpoint.impl.operation_deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try endpoint.impl.flushOutput();
    try std.testing.expectEqual(@as(usize, 0), queue.count);
    try std.testing.expectEqual(@as(u64, 2), endpoint.stats().sent_datagrams);
    try std.testing.expectEqual(@as(u64, 22), endpoint.stats().sent_bytes);
    var bytes: [32]u8 = undefined;
    try std.testing.expectEqualStrings("pending-one", (try receiver.raw.receive(io, &bytes)).data);
    try std.testing.expectEqualStrings("pending-two", (try receiver.raw.receive(io, &bytes)).data);
}

test "a waiting batch receiver drains packets already ready when awakened" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    var data: [32 * 8]u8 = undefined;
    var stage = Stage.init(&data, 8, 32);
    var idle: std.Io.Event = .unset;
    var started: std.Io.Event = .unset;
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    const Read = struct {
        fn run(socket: *Socket, receive_stage: *Stage, until: std.Io.Clock.Timestamp, event: *std.Io.Event, ready: *std.Io.Event) anyerror!usize {
            ready.set(socket.io);
            if (!socket.receiveManyWake(receive_stage, until, event)) return receive_stage.failure.?;
            return receive_stage.count;
        }
    };
    var reader = try std.Io.concurrent(io, Read.run, .{ &receiver, &stage, deadline, &idle, &started });
    defer _ = reader.cancel(io) catch 0;
    try started.wait(io);
    try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    var packets: [32]types.Outgoing = undefined;
    for (&packets) |*packet| packet.* = .{ .address = receiver.raw.address, .bytes = "ready" };
    var sent: usize = 0;
    while (sent < packets.len) sent += try sender.sendMany(packets[sent..], deadline);
    try std.testing.expectEqual(@as(usize, 32), try reader.await(io));
    for (stage.messages[0..stage.count]) |packet| try std.testing.expectEqualStrings("ready", packet.data);
}
