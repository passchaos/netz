//! Receive-batch ACK coalescing preserves per-arrival progress and delivery.
const std = @import("std");
const support = @import("rates/test_support.zig");
const Fixture = @import("protection/feedback/support.zig").Fixture;
const crypto = @import("../crypto/mod.zig");
const fec = @import("../fec/mod.zig");
const wire = @import("../wire.zig");
const types = @import("types.zig");

test "receive batch defers and coalesces ACKs with per-arrival progress" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, false, false);
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    var fixture = try Fixture.initWithOptions(io, options);
    defer fixture.deinit();
    const peer = fixture.peer;
    fixture.endpoint.impl.operation_now_ms = 100;
    for (0..4) |i| {
        var push: [wire.overhead + 1]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = @intCast(i), .timestamp = 10, .length = 1 }).encode(push[0..wire.overhead]);
        push[wire.overhead] = @intCast(i);
        var sealed: [1280]u8 = undefined;
        const record = try fixture.remote.seal(&sealed, .data, &push);
        const opened = try peer.keys.open(fixture.endpoint.impl.plain, record);
        _ = try peer.inputDeferred(opened);
    }
    try std.testing.expectEqual(@as(usize, 4), peer.session.acks.items.len);
    try std.testing.expectEqual(@as(u64, 0), fixture.endpoint.impl.stats.sent_datagrams);
    try peer.flushDeferredAcks();
    try std.testing.expectEqual(@as(u64, 1), fixture.endpoint.impl.stats.sent_datagrams);
    var wake: std.Io.Event = .unset;
    const result = fixture.endpoint.impl.socket.receiveWake(fixture.endpoint.impl.rx, types.deadline(io, .fromSeconds(1)), &wake);
    const opened = try fixture.remote.open(fixture.endpoint.impl.plain, result.packet.?.data);
    try std.testing.expectEqual(crypto.wire.Kind.data, opened.header.kind);
    var offset: usize = 0;
    var count: usize = 0;
    while (offset < opened.bytes.len) : (offset += wire.overhead) {
        const header = try wire.Header.decode(opened.bytes[offset..]);
        try std.testing.expectEqual(wire.Command.ack, header.command);
        try std.testing.expectEqual(@as(u32, @intCast(count)), header.sequence);
        try std.testing.expectEqual(@as(u32, @intCast(count + 1)), header.unacknowledged);
        try std.testing.expectEqual(@as(u32, 10), header.timestamp);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), count);
    var out: [1]u8 = undefined;
    for (0..4) |i| {
        try std.testing.expectEqual(@as(usize, 1), try peer.session.recv(&out));
        try std.testing.expectEqual(@as(u8, @intCast(i)), out[0]);
    }
}

test "receive batch coalesces ACKs recovered through deferred FEC delivery" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, false, false);
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    var fixture = try Fixture.initWithOptions(io, options);
    defer fixture.deinit();
    const peer = fixture.peer;
    fixture.endpoint.impl.operation_now_ms = 100;
    for (0..2) |i| {
        var push: [wire.overhead + 1]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .window = 128, .sequence = @intCast(i), .timestamp = 10, .length = 1 }).encode(push[0..wire.overhead]);
        push[wire.overhead] = @intCast(i);
        var frame: [fec.packet.header_size + fec.packet.length_size + push.len]u8 = undefined;
        (fec.packet.Header{ .group = 0, .index = @intCast(i), .data = 3, .parity = 2 }).encode(frame[0..fec.packet.header_size]);
        std.mem.writeInt(u16, frame[fec.packet.header_size..][0..2], @intCast(push.len + 2), .little);
        @memcpy(frame[fec.packet.header_size + 2 ..], &push);
        var sealed: [1280]u8 = undefined;
        const record = try fixture.remote.seal(&sealed, .data_fec, &frame);
        const opened = try peer.keys.open(fixture.endpoint.impl.plain, record);
        _ = try peer.inputDeferred(opened);
    }
    try std.testing.expectEqual(@as(usize, 2), peer.session.acks.items.len);
    try std.testing.expectEqual(@as(u64, 0), fixture.endpoint.impl.stats.sent_datagrams);
    try peer.flushDeferredAcks();
    try std.testing.expectEqual(@as(u64, 1), fixture.endpoint.impl.stats.sent_datagrams);
    var wake: std.Io.Event = .unset;
    const result = fixture.endpoint.impl.socket.receiveWake(fixture.endpoint.impl.rx, types.deadline(io, .fromSeconds(1)), &wake);
    const opened = try fixture.remote.open(fixture.endpoint.impl.plain, result.packet.?.data);
    try std.testing.expectEqual(crypto.wire.Kind.data, opened.header.kind);
    try std.testing.expectEqual(@as(usize, 2 * wire.overhead), opened.bytes.len);
    for (0..2) |i| {
        const header = try wire.Header.decode(opened.bytes[i * wire.overhead ..][0..wire.overhead]);
        try std.testing.expectEqual(wire.Command.ack, header.command);
        try std.testing.expectEqual(@as(u32, @intCast(i)), header.sequence);
        try std.testing.expectEqual(@as(u32, @intCast(i + 1)), header.unacknowledged);
    }
    var out: [1]u8 = undefined;
    for (0..2) |i| {
        try std.testing.expectEqual(@as(usize, 1), try peer.session.recv(&out));
        try std.testing.expectEqual(@as(u8, @intCast(i)), out[0]);
    }
}
