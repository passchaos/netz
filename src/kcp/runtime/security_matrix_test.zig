//! Real UDP security boundaries: source binding, tamper isolation and budgets.
const std = @import("std");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const crypto = @import("../crypto/mod.zig");
const wire = @import("../wire.zig");
const types = @import("types.zig");

const Sealed = struct { bytes: [1280]u8 = undefined, len: usize = 0 };

fn seal(conn: *runtime.Connection, kind: crypto.wire.Kind, payload: []const u8, tamper: bool) !Sealed {
    var result: Sealed = .{};
    var guard = conn.owner.lock();
    defer guard.unlock();
    const peer = try conn.owner.peerInstance(conn.id, conn.instance);
    const bytes = try peer.keys.seal(&result.bytes, kind, payload);
    if (tamper) bytes[bytes.len - 1] ^= 1;
    result.len = bytes.len;
    return result;
}

fn waitAuth(endpoint: *runtime.Endpoint, target: u64) !void {
    const deadline = types.deadline(endpoint.impl.io, .fromSeconds(2));
    while (endpoint.stats().authentication_failures < target) {
        if (types.nowNs(endpoint.impl.io) >= deadline.raw.nanoseconds) return error.AuthNotObserved;
        _ = try endpoint.poll(deadline);
    }
}

fn waitReceived(endpoint: *runtime.Endpoint, target: u64) !void {
    const deadline = types.deadline(endpoint.impl.io, .fromSeconds(2));
    while (endpoint.stats().received_datagrams < target) {
        if (types.nowNs(endpoint.impl.io) >= deadline.raw.nanoseconds) return error.PacketNotObserved;
        _ = try endpoint.poll(deadline);
    }
}

fn exchange(pair: *support.Pair, text: []const u8) !void {
    var out: [64]u8 = undefined;
    _ = try pair.outgoing.sendWithTimeout(text, .fromSeconds(2));
    try support.read(&pair.incoming, out[0..text.len]);
    try std.testing.expectEqualStrings(text, out[0..text.len]);
    _ = try pair.incoming.sendWithTimeout(text, .fromSeconds(2));
    try support.read(&pair.outgoing, out[0..text.len]);
    try std.testing.expectEqualStrings(text, out[0..text.len]);
}

test "tampered authenticated ACK close and OOB records preserve peer state" {
    inline for (.{ false, true }) |fec| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 1);
        defer backend.deinit();
        const io = backend.io();
        var options = support.options(fec, true, true);
        options.parameters.ack_threshold = 1;
        options.parameters.ack_delay_ms = 0;
        var pair = try support.Pair.init(io, options);
        defer pair.deinit();
        try exchange(&pair, "live");

        const before_client = pair.client.stats().authentication_failures;
        const before_server = pair.server.stats();
        const client_state = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk .{
                .send_una = peer.session.send_una,
                .receive_next = peer.session.receive_next,
                .remote_final = peer.remote_final,
                .status = peer.status,
                .received_oob = peer.owner.stats.received_oob,
            };
        };

        const close_payload = [_]u8{0} ** 9;
        const close = try seal(&pair.incoming, .close, &close_payload, true);
        try pair.server.impl.socket.send(pair.client.address(), close.bytes[0..close.len], types.deadline(io, .fromSeconds(2)));
        try waitAuth(&pair.client, before_client + 1);

        const oob = try seal(&pair.incoming, .oob, "tampered-oob", true);
        try pair.server.impl.socket.send(pair.client.address(), oob.bytes[0..oob.len], types.deadline(io, .fromSeconds(2)));
        try waitAuth(&pair.client, before_client + 2);

        var ack: [wire.overhead]u8 = undefined;
        (wire.Header{ .conv = @truncate(pair.outgoing.id), .command = .ack, .window = 256, .sequence = 0, .unacknowledged = 0 }).encode(&ack);
        const ack_packet = try seal(&pair.incoming, .data, &ack, true);
        try pair.server.impl.socket.send(pair.client.address(), ack_packet.bytes[0..ack_packet.len], types.deadline(io, .fromSeconds(2)));
        try waitAuth(&pair.client, before_client + 3);

        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            try std.testing.expectEqual(client_state.send_una, peer.session.send_una);
            try std.testing.expectEqual(client_state.receive_next, peer.session.receive_next);
            try std.testing.expectEqual(client_state.remote_final, peer.remote_final);
            try std.testing.expectEqual(client_state.status, peer.status);
            try std.testing.expectEqual(client_state.received_oob, peer.owner.stats.received_oob);
        }
        try std.testing.expectEqual(before_server.received_oob, pair.server.stats().received_oob);
        try exchange(&pair, "after-tamper");
    }
}

test "authenticated record from a wrong source address is rejected before delivery" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(false, true, true));
    defer pair.deinit();
    var raw = try @import("socket.zig").Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer raw.deinit();
    const sealed = try seal(&pair.outgoing, .oob, "wrong-source", false);
    const before = pair.server.stats();
    try raw.send(pair.server.address(), sealed.bytes[0..sealed.len], types.deadline(io, .fromSeconds(2)));
    try waitReceived(&pair.server, before.received_datagrams + 1);
    const after = pair.server.stats();
    try std.testing.expectEqual(before.invalid_packets + 1, after.invalid_packets);
    try std.testing.expectEqual(before.authentication_failures, after.authentication_failures);
    try std.testing.expectEqual(before.received_oob, after.received_oob);
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.Timeout, pair.incoming.readDatagramWithTimeout(&out, .fromMilliseconds(20)));
    _ = try pair.outgoing.sendDatagramWithTimeout("valid", .fromSeconds(2));
    const count = try pair.incoming.readDatagramWithTimeout(&out, .fromSeconds(2));
    try std.testing.expectEqualStrings("valid", out[0..count]);
}

test "runtime authentication failure budget bounds subsequent authenticated records" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(false, true, true));
    defer pair.deinit();
    {
        var guard = pair.server.impl.lock();
        defer guard.unlock();
        const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
        peer.keys.limits.authentication_failures = 2;
    }
    for (0..2) |index| {
        const payload = [_]u8{@intCast(index)};
        const tampered = try seal(&pair.outgoing, .oob, &payload, true);
        try pair.client.impl.socket.send(pair.server.address(), tampered.bytes[0..tampered.len], types.deadline(io, .fromSeconds(2)));
    }
    try waitAuth(&pair.server, 2);
    const valid = try seal(&pair.outgoing, .oob, "over-budget", false);
    const before = pair.server.stats();
    try pair.client.impl.socket.send(pair.server.address(), valid.bytes[0..valid.len], types.deadline(io, .fromSeconds(2)));
    try waitReceived(&pair.server, before.received_datagrams + 1);
    const after = pair.server.stats();
    try std.testing.expectEqual(before.received_oob, after.received_oob);
    try std.testing.expect(after.authentication_failures >= 3);
    {
        var guard = pair.server.impl.lock();
        defer guard.unlock();
        const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
        try std.testing.expectEqual(@as(u64, 2), peer.keys.authentication_failures);
    }
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.Timeout, pair.incoming.readDatagramWithTimeout(&out, .fromMilliseconds(20)));
}
