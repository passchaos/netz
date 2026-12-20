const std = @import("std");
const wire = @import("../wire.zig");
const crypto = @import("../crypto/mod.zig");
const codec = @import("compact_ack.zig");
const Batch = @import("../receive/compact_acks.zig").Batch;
const Session = @import("../session.zig").Session;
const support = @import("rates/test_support.zig");
const Fixture = @import("protection/feedback/support.zig").Fixture;

test "compact ACK round-trips a batch across sequence and timestamp wrap" {
    var source: [3 * wire.overhead]u8 = undefined;
    for (0..3) |index| {
        const sequence = @as(u32, 0xfffffffe) +% @as(u32, @intCast(index));
        (wire.Header{
            .conv = 42,
            .command = .ack,
            .window = 253,
            .timestamp = sequence,
            .sequence = sequence,
            .unacknowledged = sequence +% 1,
        }).encode(source[index * wire.overhead ..][0..wire.overhead]);
    }
    var encoded: [codec.packed_capacity]u8 = undefined;
    const packed_bytes = codec.pack(&source, &encoded, 42).?;
    try std.testing.expectEqual(@as(usize, 26), packed_bytes.len);
    var destination: [source.len]u8 = undefined;
    const batch = try Batch.read(packed_bytes, source.len);
    for (0..batch.count()) |index| batch.header(index, 42).encode(destination[index * wire.overhead ..][0..wire.overhead]);
    try std.testing.expectEqualSlices(u8, &source, &destination);
    try std.testing.expectError(error.InvalidPacket, Batch.read(packed_bytes[0 .. packed_bytes.len - 1], source.len));
    try std.testing.expectError(error.InvalidPacket, Batch.read(packed_bytes, source.len - 1));

    // An out-of-order ACK can report a cumulative cursor behind its sequence.
    source[16] = 0;
    try std.testing.expect(codec.pack(&source, &encoded, 42) == null);
}

test "compact standalone ACK keeps configured FEC protection" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protect| {
        var options = support.options(true, false, false);
        options.fec_protect_acks = protect;
        options.parameters.ack_threshold = 1;
        options.parameters.ack_delay_ms = 0;
        var fixture = try Fixture.initWithOptions(backend.io(), options);
        defer fixture.deinit();
        fixture.peer.ackFeatures().compact_ack_tx = true;
        var data: [wire.overhead + 1]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .length = 1 }).encode(data[0..wire.overhead]);
        data[wire.overhead] = 69;
        try fixture.deliver(.data, &data, 20);
        const response = try fixture.response();
        if (protect) {
            try std.testing.expectEqual(crypto.wire.Kind.data_fec, response.header.kind);
        } else {
            try std.testing.expectEqual(crypto.wire.Kind.compact_ack, response.header.kind);
            try std.testing.expectEqual(@as(usize, 10), response.bytes.len);
            const batch = try Batch.read(response.bytes, wire.overhead);
            const ack = batch.header(0, 42);
            try std.testing.expectEqual(@as(u32, 1), ack.unacknowledged);
        }
    }
}

test "compact ACK requires capability and rejects a malformed extent before retirement" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), false);
    defer fixture.deinit();
    const session = &fixture.peer.session;
    session.current = 10;
    try session.send("data");
    try session.flush();
    _ = try fixture.response();
    var raw: [wire.overhead]u8 = undefined;
    (wire.Header{
        .conv = 42,
        .command = .ack,
        .window = 128,
        .timestamp = 10,
        .unacknowledged = 1,
    }).encode(&raw);
    var encoded: [codec.packed_capacity]u8 = undefined;
    const compact = codec.pack(&raw, &encoded, 42).?;

    try std.testing.expectError(error.UnsupportedPacket, fixture.deliver(.compact_ack, compact, 20));
    fixture.peer.ackFeatures().compact_ack_offered = true;
    try session.setMtu(session.config.mtu + 24);
    try std.testing.expectError(error.InvalidPacket, fixture.deliver(.compact_ack, compact[0..9], 25));
    var future: [18]u8 = @splat(0);
    @memcpy(future[0..10], compact);
    std.mem.writeInt(u32, future[14..18], 1, .little);
    try std.testing.expectError(error.InvalidAcknowledgment, fixture.deliver(.compact_ack, &future, 25));
    try std.testing.expectEqual(@as(usize, 1), session.pendingSend());
    try std.testing.expect(!session.rtt_sampled);
    try fixture.deliver(.compact_ack, compact, 30);
    try std.testing.expectEqual(@as(usize, 0), session.pendingSend());
    try std.testing.expectEqual(@as(u32, 20), session.smoothed_rtt);
}

fn discard(_: ?*anyopaque, _: []const u8) !void {}

test "direct compact and ordinary ACK batches agree on repeated sequence progress" {
    var ordinary = try Session.init(std.testing.allocator, 42, .{}, .{ .send = discard });
    defer ordinary.deinit();
    var compact = try Session.init(std.testing.allocator, 42, .{}, .{ .send = discard });
    defer compact.deinit();
    for ([_]*Session{ &ordinary, &compact }) |session| {
        session.send_next = 0xfffffffe;
        session.send_una = session.send_next;
        session.cwnd = 8;
        session.increment = @as(u64, session.cwnd) * session.mss();
        for (0..4) |_| try session.send("data");
        try session.update(10);
    }
    const sequences = [_]u32{ 0xfffffffe, 0xfffffffe, 0, 1 };
    var raw: [sequences.len * wire.overhead]u8 = undefined;
    for (sequences, 0..) |sn, i| {
        (wire.Header{
            .conv = 42,
            .command = .ack,
            .window = 128,
            .timestamp = 10,
            .sequence = sn,
            .unacknowledged = sn +% 1,
        }).encode(raw[i * wire.overhead ..][0..wire.overhead]);
    }
    var encoded: [codec.packed_capacity]u8 = undefined;
    const batch = try Batch.read(codec.pack(&raw, &encoded, 42).?, compact.packet_buffer.len);
    const expected = try ordinary.inputDeferredAtWithProgress(&raw, 30);
    try std.testing.expectEqual(@as(u32, 3), expected);
    try std.testing.expectEqual(expected, try compact.inputCompactAcksAt(batch, 30, true));
    try std.testing.expectEqual(@as(usize, 0), compact.pendingSend());
    try std.testing.expectEqual(ordinary.send_una, compact.send_una);
    try std.testing.expectEqual(ordinary.cwnd, compact.cwnd);
    try std.testing.expectEqual(ordinary.smoothed_rtt, compact.smoothed_rtt);
    try std.testing.expectEqual(ordinary.rx_rto, compact.rx_rto);
}
