//! Authenticated zero-gap qualification scales partial runtime parity.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");
const arq = @import("../../wire.zig");
const policy = @import("../../fec/policy.zig");
const feedback = @import("feedback/mod.zig");
const wire = @import("feedback/wire.zig");
const Fixture = @import("feedback/support.zig").Fixture;
const Count = struct {
    var base: *const std.Io.VTable = undefined;
    var fec_packets: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        for (messages) |m| {
            if (crypto.wire.Header.decode(m.data_ptr[0..m.data_len])) |h| {
                if (h.kind == .data_fec) fec_packets += 1;
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};
test "zero-gap and single-gap reports enable proportional partial runtime parity and a multi-gap restores full parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, false, false);
    options.parameters.fec_data = 10;
    options.parameters.fec_parity = 3;
    var fixture = try Fixture.initWithOptions(io, options);
    defer fixture.deinit();
    var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
    const peer = fixture.peer;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 20;
    peer.session.rtt_variance = 20;
    Count.base = io.vtable;
    var table = io.vtable.*;
    table.netSend = Count.send;
    fixture.endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };

    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = peer.encoder.?.first_at.?;
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    const state = policy.state(peer.encoder.?.frame);
    state.partial.clean = 32;
    state.partial.last_at = @truncate(first);
    Count.fec_packets = 0;
    try peer.tick(first + 5);
    try std.testing.expect(state.feedback.pending);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    var id: u32 = 0;
    for (0..4) |_| {
        const response = try fixture.response();
        if (response.header.kind == .ping) id = wire.decode(response.bytes).?.query;
    }
    try fixture.deliver(.pong, &wire.report(id, 0), first + 6);
    try std.testing.expect(state.feedback.ready(peer.session.send_una, @truncate(first + 6)));
    try std.testing.expectEqual(@as(u8, 0), state.feedback.remote_gap);
    peer.encoder.?.acknowledge(1);

    const next = first + 30;
    fixture.endpoint.impl.operation_now_ms = next;
    peer.session.current = @truncate(next);
    try peer.session.send("y");
    try peer.session.flush();
    state.partial.last_at = @truncate(next);
    Count.fec_packets = 0;
    try peer.tick(next + 5);
    try std.testing.expectEqual(@as(usize, 0), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), peer.encoder.?.count);

    try fixture.deliver(.pong, &wire.report(id, 1), next + 6);
    try std.testing.expectEqual(@as(u8, 32), state.partial.clean);
    try std.testing.expectEqual(@as(u8, 1), state.feedback.remote_gap);
    peer.encoder.?.acknowledge(2);
    const last = next + 30;
    fixture.endpoint.impl.operation_now_ms = last;
    peer.session.current = @truncate(last);
    try peer.session.send("z");
    try peer.session.flush();
    state.partial.last_at = @truncate(last);
    Count.fec_packets = 0;
    try peer.tick(last + 5);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), peer.encoder.?.count);

    try fixture.deliver(.pong, &wire.report(id, 2), last + 6);
    try std.testing.expectEqual(@as(u8, 0), state.partial.clean);
    try std.testing.expectEqual(@as(u8, 2), state.feedback.remote_gap);
    peer.encoder.?.acknowledge(3);
    const final = last + 30;
    fixture.endpoint.impl.operation_now_ms = final;
    peer.session.current = @truncate(final);
    try peer.session.send("w");
    try peer.session.flush();
    Count.fec_packets = 0;
    try peer.tick(final + 5);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), peer.encoder.?.count);
}
test "retransmission invalidates clean report until a fresh zero-gap report" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, false, false);
    options.parameters.fec_data = 10;
    options.parameters.fec_parity = 3;
    var fixture = try Fixture.initWithOptions(io, options);
    defer fixture.deinit();
    const peer = fixture.peer;
    const state = policy.state(peer.encoder.?.frame);
    const base: u32 = @truncate(fixture.endpoint.impl.operation_now_ms);
    for (1..33) |i| peer.encoder.?.acknowledgeLink(@intCast(i), true, base + @as(u32, @intCast(i)));
    try std.testing.expect(state.partial.qualified(base + 32));
    state.feedback.reported = true;
    state.feedback.probe_at = base + 32;
    state.feedback.report_prefix = 32;
    try std.testing.expect(state.feedback.ready(32, base + 32));
    peer.session.stats.timeout_retransmits += 1;
    try @import("parity.zig").update(&peer.encoder.?, &peer.session, &peer.decoder.?, base + 33);
    try std.testing.expectEqual(@as(u8, 32), state.partial.clean);
    try std.testing.expect(!state.feedback.reported);
    try std.testing.expect(!state.feedback.ready(32, base + 33));
    try std.testing.expect(!@import("../../fec/parity/mod.zig").partialEligible(&peer.encoder.?, state, base + 33));
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 20;
    peer.session.rtt_variance = 0;
    peer.session.send_una = 32;
    var record: [arq.overhead]u8 = undefined;
    (arq.Header{ .conv = 42, .command = .push, .window = 256, .sequence = 32 }).encode(&record);
    try peer.encoder.?.push(&record, base + 34);
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    feedback.tick(peer, base + 34);
    try std.testing.expect(state.feedback.pending);
    const request = try fixture.response();
    const id = wire.decode(request.bytes).?.query;
    try fixture.deliver(.pong, &wire.report(id, 0), base + 35);
    try std.testing.expect(state.feedback.ready(32, base + 35));
    try std.testing.expect(@import("../../fec/parity/mod.zig").partialEligible(&peer.encoder.?, state, base + 35));
}
test "short-RTT progress qualifies partial link history without spacing RTT requirement" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const peer = fixture.peer;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 2;
    peer.session.rtt_variance = 1;
    var ack: [arq.overhead]u8 = undefined;
    for (0..32) |i| {
        const at = fixture.endpoint.impl.operation_now_ms + @as(u64, @intCast(i * 3));
        fixture.endpoint.impl.operation_now_ms = at;
        peer.session.current = @truncate(at);
        try peer.session.send("x");
        try peer.session.flush();
        (arq.Header{ .conv = 42, .command = .ack, .window = 256, .timestamp = @truncate(at), .sequence = @intCast(i), .unacknowledged = @intCast(i + 1) }).encode(&ack);
        try fixture.deliver(.data, &ack, at + 2);
    }
    const state = policy.state(peer.encoder.?.frame);
    try std.testing.expectEqual(@as(u8, 32), state.partial.clean);
    try std.testing.expect(state.partial.qualified(@truncate(fixture.endpoint.impl.operation_now_ms)));
    try std.testing.expectEqual(@as(u8, 32), state.link.clean);
}

test "half-qualified clean progress prefetches a report without enabling adaptation" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, false, false);
    options.parameters.fec_data = 10;
    options.parameters.fec_parity = 3;
    var fixture = try Fixture.initWithOptions(io, options);
    defer fixture.deinit();
    const peer = fixture.peer;
    const state = policy.state(peer.encoder.?.frame);
    const base: u32 = @truncate(fixture.endpoint.impl.operation_now_ms);
    for (1..17) |i| peer.encoder.?.acknowledgeLink(@intCast(i), true, base + @as(u32, @intCast(i)));
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 20;
    peer.session.rtt_variance = 0;
    peer.session.send_una = 16;
    var record: [arq.overhead]u8 = undefined;
    (arq.Header{ .conv = 42, .command = .push, .window = 256, .sequence = 16 }).encode(&record);
    try peer.encoder.?.push(&record, base + 16);
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    state.acknowledged.end = 32;
    try std.testing.expectEqual(@as(u8, 16), state.partial.clean);
    try std.testing.expect(!state.partial.qualified(base + 16));
    feedback.tick(peer, base + 17);
    try std.testing.expect(state.feedback.pending);
    const request = try fixture.response();
    const id = wire.decode(request.bytes).?.query;
    try fixture.deliver(.pong, &wire.report(id, 0), base + 18);
    try std.testing.expect(state.feedback.partialReady(16, base + 18));
    try std.testing.expect(!@import("../../fec/parity/mod.zig").partialEligible(&peer.encoder.?, state, base + 18));
    for (17..33) |i| peer.encoder.?.acknowledgeLink(@intCast(i), true, base + @as(u32, @intCast(i)));
    try std.testing.expect(state.partial.qualified(base + 32));
    try std.testing.expect(@import("../../fec/parity/mod.zig").partialEligible(&peer.encoder.?, state, base + 32));
}

test "retention-safe stability accepts reorder jitter and rejects exhausted retention" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const peer = fixture.peer;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 20;
    peer.session.rtt_variance = 12;
    try std.testing.expect(@import("parity.zig").stable(&peer.session, &peer.encoder.?, &peer.decoder.?));
    peer.session.rtt_variance = 40;
    try std.testing.expect(!@import("parity.zig").stable(&peer.session, &peer.encoder.?, &peer.decoder.?));
    peer.session.rtt_sampled = false;
    try std.testing.expect(!@import("parity.zig").stable(&peer.session, &peer.encoder.?, &peer.decoder.?));
}
