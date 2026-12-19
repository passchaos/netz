//! Receive into free owned slots without overwriting retained datagrams.
const std = @import("std");
const Socket = @import("../socket.zig").Socket;
const Stage = @import("receive.zig").Stage;
const native = @import("native.zig");
const types = @import("types.zig");
const source = @import("../source_info.zig");

fn put(socket: *Socket, stage: *Stage, slot: usize, packet: std.Io.net.IncomingMessage, local: ?types.Source) void {
    var message = packet;
    message.control = &.{};
    if (socket.source_enabled and local == null) message.flags.trunc = true;
    stage.save(slot, message, local);
    stage.pool.append(slot);
}
fn putNative(socket: *Socket, stage: *Stage, slots: []const usize, packets: []const std.Io.net.IncomingMessage) void {
    for (packets, 0..) |packet, index| {
        const local = if (socket.source_enabled)
            source.parse(packet.control, socket.raw.address.getPort()) catch null
        else
            null;
        put(socket, stage, slots[index], packet, local);
    }
}
fn countFast(socket: *Socket, stage: *Stage, count: usize) void {
    socket.fast_received += count;
    if (socket.fast_received >= 64) {
        stage.should_yield = true;
        socket.fast_received = 0;
    }
}

pub fn receive(socket: *Socket, stage: *Stage, deadline: std.Io.Clock.Timestamp, event: *std.Io.Event) bool {
    if (deadline.clock != .awake) {
        stage.failure = error.InvalidDeadline;
        return false;
    }
    if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(socket.io).nanoseconds) {
        stage.failure = error.Timeout;
        return false;
    }
    socket.io.checkCancel() catch |err| {
        stage.failure = err;
        return false;
    };
    stage.failure = null;
    stage.pool.clearNew();
    if (stage.pool.can_dispatch) return true;
    var indices: [types.max_batch]usize = undefined;
    const slots = stage.pool.freeSlots(stage.capacity, &indices);
    std.debug.assert(slots.len > 0);
    var buffers: [types.max_batch][]u8 = undefined;
    for (slots, 0..) |slot, index| buffers[index] = stage.buffer(slot);
    var packets: [types.max_batch]std.Io.net.IncomingMessage = undefined;
    if (socket.nativeIo() and slots.len > 1) {
        const count = native.receive(socket.raw.handle, buffers[0..slots.len], &packets, if (socket.source_enabled) stage.controls[0..slots.len] else null) catch |err| {
            stage.failure = err;
            return stage.pool.count > 0;
        };
        if (count > 0) {
            putNative(socket, stage, slots, packets[0..count]);
            countFast(socket, stage, count);
            return true;
        }
    }
    const received = socket.receiveWake(buffers[0], deadline, event);
    if (received.packet) |packet| {
        put(socket, stage, slots[0], packet, received.local_source);
        stage.should_yield = stage.should_yield or received.should_yield;
        if (socket.nativeIo() and socket.fast_received == 0 and !received.should_yield) socket.fast_received = 1;
    }
    stage.failure = received.failure;
    if (received.packet != null and received.failure == null and slots.len > 1 and socket.nativeIo() and
        std.Io.Clock.awake.now(socket.io).nanoseconds < deadline.raw.nanoseconds)
    {
        socket.io.checkCancel() catch |err| {
            stage.failure = err;
            return true;
        };
        const count = native.receive(socket.raw.handle, buffers[1..slots.len], &packets, if (socket.source_enabled) stage.controls[0 .. slots.len - 1] else null) catch |err| {
            stage.failure = err;
            return true;
        };
        putNative(socket, stage, slots[1..], packets[0..count]);
        countFast(socket, stage, count);
    }
    return stage.pool.count > 0;
}

test "expired and cancelled pooled reads preserve retained bytes and unread packets" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var backend = try @import("../../../runtime.zig").Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    for ([_][]const u8{ "one", "two", "three" }) |bytes| try sender.send(receiver.raw.address, bytes, deadline);
    var data: [3 * 8]u8 = undefined;
    var stage = Stage.initPool(&data, 8, 3, 2);
    var idle: std.Io.Event = .unset;
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    try std.testing.expect(!receiver.receiveManyWake(&stage, expired, &idle));
    try std.testing.expectEqual(@as(usize, 0), stage.pool.count);
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqual(@as(usize, 2), stage.pool.count);
    stage.pool.mark(0, 7);
    stage.pool.consume(1);
    stage.pool.compact();
    stage.pool.clearNew();
    stage.pool.can_dispatch = true;
    try std.testing.expect(!receiver.receiveManyWake(&stage, expired, &idle));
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
    receiver.io = io;
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqual(@as(usize, 1), stage.pool.count);
    try std.testing.expectEqualStrings("one", stage.messages[0].data);
    stage.pool.can_dispatch = false;
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqualStrings("one", stage.messages[0].data);
    try std.testing.expectEqualStrings("three", stage.messages[stage.pool.order[1]].data);
    try std.testing.expect(stage.pool.new_mask & @import("reader_pool.zig").Pool.bit(0) == 0);
}

test "the spare receive slot owns payload and wildcard source metadata" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    var backend = try @import("../../../runtime.zig").Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .unspecified(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    const first: std.Io.net.IpAddress = .{ .ip4 = .loopback(receiver.raw.address.getPort()) };
    var bytes: [types.max_batch][1]u8 = undefined;
    var packets: [types.max_batch]types.Outgoing = undefined;
    for (&packets, 0..) |*packet, index| {
        bytes[index][0] = @intCast(index);
        packet.* = .{ .address = first, .bytes = &bytes[index] };
    }
    var sent: usize = 0;
    while (sent < packets.len) sent += try sender.sendMany(packets[sent..], deadline);
    var data: [33 * 8]u8 = undefined;
    var stage = Stage.initPool(&data, 8, 33, types.max_batch);
    var idle: std.Io.Event = .unset;
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqual(types.max_batch, stage.pool.count);
    for (0..types.max_batch) |slot| stage.pool.mark(slot, 7);
    stage.pool.clearNew();
    var second = first;
    second.ip4.bytes[3] = 2;
    try sender.send(second, "extra", deadline);
    try std.testing.expect(receiver.receiveManyWake(&stage, deadline, &idle));
    try std.testing.expectEqualStrings("extra", stage.message(types.max_batch).data);
    const local = stage.localSource(types.max_batch).?;
    try std.testing.expect(local.address.eql(&second));
    try std.testing.expectEqual(@as(u8, 0), stage.messages[0].data[0]);
    try std.testing.expect(stage.localSource(0).?.address.eql(&first));
}
