//! Concurrent stream ownership must not strand an active single-slot message reader.
const std = @import("std");
const builtin = @import("builtin");
const runtime = @import("../mod.zig");
const Backend = @import("../../../runtime.zig").Backend;
const Outgoing = @import("types.zig").Outgoing;
const messages = [_][]const u8{ "one", "two", "three" };

fn accept(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(5));
}
fn readStream(connection: *runtime.Connection) anyerror!void {
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try connection.readWithTimeout(&byte, .fromSeconds(5)));
    try std.testing.expectEqualStrings("!", &byte);
}
fn readMessages(connection: *runtime.Connection, count: usize) anyerror!void {
    var bytes: [16]u8 = undefined;
    for (messages[0..count], 0..) |expected, index| {
        const n = connection.readDatagramWithTimeout(&bytes, .fromMilliseconds(250)) catch |err| {
            if (err != error.Canceled) {
                var guard = connection.owner.lock();
                defer guard.unlock();
                const stats = connection.owner.stats;
                std.debug.print("message {d}: {s}; accepted={d} dropped={d} max_batch={d}\n", .{ index, @errorName(err), stats.received_oob, stats.dropped_oob, stats.max_received_batch });
            }
            return err;
        };
        try std.testing.expectEqualStrings(expected, bytes[0..n]);
    }
}
fn awaitReceive(endpoint: *runtime.Endpoint) !void {
    const io = endpoint.impl.io;
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (endpoint.impl.receive_mutex.tryLock()) {
        endpoint.impl.receive_mutex.unlock(io);
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline.raw.nanoseconds) return error.ReaderNeverStarted;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn exercise(io: std.Io, batch_size: u8, fec: bool, read_count: usize, other_peer: bool, cancel_reader: bool) !void {
    const options: runtime.Options = .{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .datagrams = true, .fec_data = if (fec) 3 else 0, .fec_parity = if (fec) 2 else 0 }, .max_queued_datagrams = 1, .udp_batch_size = batch_size };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var accepted = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepted.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var connection = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer connection.abort();
    var remote = try accepted.await(io);
    defer remote.abort();
    var stream_reader = try std.Io.concurrent(io, readStream, .{&remote});
    defer stream_reader.cancel(io) catch {};
    try awaitReceive(&listener);

    const Probe = struct {
        var original: *const fn (?*anyopaque, *const u32, u32, std.Io.Timeout) std.Io.Cancelable!void = undefined;
        var target: *runtime.Connection = undefined;
        var park_event: *std.Io.Event = undefined;
        var backend_io: std.Io = undefined;
        fn wait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: std.Io.Timeout) std.Io.Cancelable!void {
            const subscribed = subscribed: {
                var guard = target.owner.lock();
                defer guard.unlock();
                const peer = target.owner.peerInstance(target.id, target.instance) catch return error.Canceled;
                if (!@import("../waiters/signals.zig").enabled(target.owner) and ptr == &target.owner.progress.raw) break :subscribed true;
                if (@import("../waiters/signals.zig").enabled(target.owner) and target.owner.waiters().contains(.{ .id = target.id, .instance = peer.instance }, ptr)) break :subscribed true;
                break :subscribed false;
            };
            if (subscribed) park_event.set(backend_io);
            try original(userdata, ptr, expected, timeout);
        }
    };
    var parked: std.Io.Event = .unset;
    var table = io.vtable.*;
    Probe.original = table.futexWait;
    Probe.target = &remote;
    Probe.park_event = &parked;
    Probe.backend_io = io;
    table.futexWait = Probe.wait;
    listener.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer listener.impl.io = io;
    var message_reader = try std.Io.concurrent(io, readMessages, .{ &remote, read_count });
    defer message_reader.cancel(io) catch {};
    const park_deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (!parked.isSet()) parked.waitTimeout(io, .{ .deadline = park_deadline }) catch |err| {
        if (err != error.Timeout) return err;
        if (std.Io.Clock.awake.now(io).nanoseconds >= park_deadline.raw.nanoseconds) return error.ReaderNeverParked;
    };
    if (cancel_reader) {
        try std.testing.expectError(error.Canceled, message_reader.cancel(io));
        var guard = remote.owner.lock();
        defer guard.unlock();
        try std.testing.expectEqual(@as(u32, 0), (try remote.owner.peerInstance(remote.id, remote.instance)).datagrams.?.readerState().waiters);
    }

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    {
        // Let the real socket receive finish while state ownership delays
        // dispatch until every encrypted message has entered the UDP queue.
        var receiver_guard = listener.impl.lock();
        defer receiver_guard.unlock();
        var sender_guard = try client.impl.lockBefore(deadline);
        defer sender_guard.unlock();
        const peer = try client.impl.peerInstance(connection.id, connection.instance);
        var ciphertext: [3][1280]u8 = undefined;
        var packets: [3]Outgoing = undefined;
        for (messages, 0..) |message, index| packets[index] = .{ .address = listener.address(), .bytes = try peer.keys.seal(&ciphertext[index], .oob, message), .source = peer.local_source };
        var sent: usize = 0;
        while (sent < packets.len) sent += try client.impl.socket.sendMany(packets[sent..], deadline);
    }
    if (!cancel_reader) try message_reader.await(io);
    if (other_peer) {
        var next_accept = try std.Io.concurrent(io, accept, .{&listener});
        defer if (next_accept.cancel(io)) |value| {
            var conn = value;
            conn.abort();
        } else |_| {};
        var second = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
        defer second.abort();
        var second_remote = try next_accept.await(io);
        defer second_remote.abort();
        var second_reader = try std.Io.concurrent(io, readStream, .{&second_remote});
        defer second_reader.cancel(io) catch {};
        try std.testing.expectEqual(@as(usize, 1), try second.sendWithTimeout("!", .fromSeconds(5)));
        try second_reader.await(io);
    }
    try std.testing.expectEqual(@as(usize, 1), try connection.sendWithTimeout("!", .fromSeconds(5)));
    try stream_reader.await(io);
    if (!cancel_reader) {
        var bytes: [16]u8 = undefined;
        for (messages[read_count..]) |expected| {
            const n = try remote.readDatagramWithTimeout(&bytes, .fromMilliseconds(250));
            try std.testing.expectEqualStrings(expected, bytes[0..n]);
        }
    }
    const stats = listener.stats();
    if (!cancel_reader) {
        try std.testing.expectEqual(@as(u64, 3), stats.received_oob);
        try std.testing.expectEqual(@as(u64, 0), stats.dropped_oob);
        try std.testing.expectEqual(@as(u64, 0), stats.dropped_staged_datagrams);
    }
    try std.testing.expect(listener.impl.receive_mutex.tryLock());
    defer listener.impl.receive_mutex.unlock(io);
    var guard = listener.impl.lock();
    defer guard.unlock();
    try std.testing.expect(listener.impl.rx_stage.?.pool.count < listener.impl.rx_stage.?.capacity);
    try std.testing.expectEqual(@as(u32, 0), (try remote.owner.peerInstance(remote.id, remote.instance)).datagrams.?.readerState().waiters);
}

test "blocked stream receiver preserves a batch for a waiting single-slot datagram reader" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]u8{ 1, 4 }) |executors| {
        var backend = try Backend.initWithExecutors(std.testing.allocator, executors);
        defer backend.deinit();
        for ([_]u8{ 1, 32 }) |batch_size| for ([_]bool{ false, true }) |fec| try exercise(backend.io(), batch_size, fec, 3, false, false);
    }
}
test "active datagram reader preserves a batch across stream polling" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options: runtime.Options = .{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .datagrams = true }, .max_queued_datagrams = 8, .udp_batch_size = 32 };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var accepted = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepted.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var connection = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer connection.abort();
    var remote = try accepted.await(io);
    defer remote.abort();
    try connection.sendDatagramWithTimeout("prime", .fromSeconds(1));
    var buffer: [16]u8 = undefined;
    const prime_count = try remote.readDatagramWithTimeout(&buffer, .fromSeconds(2));
    try std.testing.expectEqualStrings("prime", buffer[0..prime_count]);

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    {
        var receiver_guard = listener.impl.lock();
        defer receiver_guard.unlock();
        var sender_guard = try client.impl.lockBefore(deadline);
        defer sender_guard.unlock();
        const peer = try client.impl.peerInstance(connection.id, connection.instance);
        var ciphertext: [3][1280]u8 = undefined;
        var packets: [3]Outgoing = undefined;
        for ([_][]const u8{ "one", "two", "three" }, 0..) |message, index| packets[index] = .{ .address = listener.address(), .bytes = try peer.keys.seal(&ciphertext[index], .oob, message), .source = peer.local_source };
        var sent: usize = 0;
        while (sent < packets.len) sent += try client.impl.socket.sendMany(packets[sent..], deadline);
    }
    // The reader is active between calls (seen=true, waiters=0) while a
    // stream-side poll owns reception and sees the whole datagram batch.
    const event = try listener.poll(deadline);
    try std.testing.expect(event != null);
    for ([_][]const u8{ "one", "two", "three" }) |expected| {
        const n = try remote.readDatagramWithTimeout(&buffer, .fromMilliseconds(500));
        try std.testing.expectEqualStrings(expected, buffer[0..n]);
    }
    const stats = listener.stats();
    try std.testing.expectEqual(@as(u64, 4), stats.received_oob);
    try std.testing.expectEqual(@as(u64, 0), stats.dropped_oob);
    try std.testing.expectEqual(@as(u64, 0), stats.dropped_staged_datagrams);
}

test "held datagrams do not block another peer's handshake and reliable stream" {
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    try exercise(backend.io(), 32, false, 1, true, false);
}
test "portable single-packet reception preserves a waiting message consumer" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    try exercise(threaded.io(), 1, false, 3, false, false);
}
test "cancelled message consumer releases interest ownership and stream reception" {
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    try exercise(backend.io(), 32, false, 3, false, true);
}

test "held ciphertext cannot bind to a replacement connection instance" {
    const crypto = @import("../../crypto/mod.zig");
    const Socket = @import("../socket.zig").Socket;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    const parameters: @import("../../handshake/wire.zig").Parameters = .{ .datagrams = true };
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = parameters, .max_queued_datagrams = 1 });
    defer endpoint.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const old = try endpoint.impl.create(42, sender.raw.address, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, true);
    old.status = .active;
    old.datagrams.?.readerState().seen = true;
    try std.testing.expect(try old.datagrams.?.push("ready"));
    var keys = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .client, .{});
    defer keys.deinit();
    var encrypted: [128]u8 = undefined;
    const packet = try keys.seal(&encrypted, .oob, "old");
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try sender.send(endpoint.address(), packet, deadline);
    _ = try endpoint.poll(deadline);
    {
        var guard = endpoint.impl.lock();
        defer guard.unlock();
        endpoint.impl.remove(42);
        const replacement = try endpoint.impl.create(42, sender.raw.address, psk, [_]u8{3} ** 32, [_]u8{4} ** 32, parameters, parameters, true);
        replacement.status = .active;
        replacement.datagrams.?.readerState().seen = true;
        try std.testing.expect(try replacement.datagrams.?.push("new"));
    }
    while (endpoint.stats().authentication_failures == 0) _ = try endpoint.poll(deadline);
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    var bytes: [16]u8 = undefined;
    const n = try connection.readDatagramWithTimeout(&bytes, .fromSeconds(1));
    try std.testing.expectEqualStrings("new", bytes[0..n]);
    try std.testing.expectEqual(@as(u64, 0), endpoint.stats().received_oob);
    try std.testing.expect(endpoint.impl.receive_mutex.tryLock());
    defer endpoint.impl.receive_mutex.unlock(io);
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.rx_stage.?.pool.count);
}
