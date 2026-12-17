const std = @import("std");
const support = @import("../../rates/test_support.zig");
const types = @import("../../types.zig");
const crypto = @import("../../../crypto/mod.zig");
const arq = @import("../../../wire.zig");
const policy = @import("../../../fec/policy.zig");
const feedback = @import("mod.zig");
const wire = @import("wire.zig");
const Fixture = struct {
    endpoint: support.runtime.Endpoint,
    peer: *@import("../../peer.zig").Peer,
    remote: crypto.Context,
    fn init(io: std.Io, enabled: bool) !Fixture {
        return initWithDatagrams(io, enabled, false);
    }
    fn initWithDatagrams(io: std.Io, enabled: bool, datagrams: bool) !Fixture {
        const options = support.options(enabled, false, datagrams);
        var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
        errdefer endpoint.deinit();
        const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
        const remote = try crypto.Context.init(options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, options.parameters.suite, .server, .{});
        return .{ .endpoint = endpoint, .peer = peer, .remote = remote };
    }
    fn deinit(self: *Fixture) void {
        self.remote.deinit();
        self.endpoint.deinit();
    }
    fn deliver(self: *Fixture, kind: crypto.wire.Kind, bytes: []const u8, now_ms: u64) !void {
        var packet: [1280]u8 = undefined;
        const sealed = try self.remote.seal(&packet, kind, bytes);
        self.endpoint.impl.operation_now_ms = now_ms;
        _ = try self.peer.input(try self.peer.keys.open(self.endpoint.impl.plain, sealed));
    }
    fn response(self: *Fixture) !crypto.Opened {
        var wake: std.Io.Event = .unset;
        const result = self.endpoint.impl.socket.receiveWake(self.endpoint.impl.rx, types.deadline(self.endpoint.impl.io, .fromSeconds(1)), &wake);
        return self.remote.open(self.endpoint.impl.plain, result.packet.?.data);
    }
    fn mature(self: *Fixture) void {
        self.peer.session.rtt_sampled = true;
        self.peer.session.smoothed_rtt = 20;
        self.peer.session.rtt_variance = 0;
        self.peer.session.rx_rto = 30;
        policy.state(self.peer.encoder.?.frame).link = .{ .clean = 32, .last_ack_at = @truncate(self.endpoint.impl.operation_now_ms) };
    }
};
test "short sampled RTT can query the actual receiver for a pending partial group" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    fixture.mature();
    fixture.peer.session.smoothed_rtt = 2;
    fixture.peer.session.rtt_variance = 1;
    feedback.tick(fixture.peer, @truncate(first + 5));
    const state = policy.state(fixture.peer.encoder.?.frame);
    try std.testing.expect(state.feedback.pending);
    const request = try fixture.response();
    try std.testing.expectEqual(crypto.wire.Kind.ping, request.header.kind);
    try std.testing.expectEqual(state.feedback.sent_query, wire.decode(request.bytes).?.query);
}
test "authenticated receiver reports missing records and caches the worst duplicate query" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const request = wire.query(1);
    try fixture.deliver(.ping, &request, 0);
    var response = try fixture.response();
    try std.testing.expectEqual(crypto.wire.Kind.pong, response.header.kind);
    try std.testing.expectEqual(@as(u8, 0), wire.decode(response.bytes).?.report.gap);
    var skipped: [1280]u8 = undefined;
    for (0..3) |_| _ = try fixture.remote.seal(&skipped, .ping, &.{});
    try fixture.deliver(.ping, &request, 1);
    response = try fixture.response();
    try std.testing.expectEqual(@as(u8, 3), wire.decode(response.bytes).?.report.gap);
    try fixture.deliver(.ping, &request, 2);
    response = try fixture.response();
    try std.testing.expectEqual(@as(u8, 3), wire.decode(response.bytes).?.report.gap);
    const fresh = wire.query(2);
    try fixture.deliver(.ping, &fresh, 3);
    response = try fixture.response();
    try std.testing.expectEqual(@as(u8, 0), wire.decode(response.bytes).?.report.gap);
}
test "empty, unknown-version and non-FEC pings retain legacy empty pong behavior" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    inline for (.{ false, true }) |enabled| {
        var fixture = try Fixture.init(backend.io(), enabled);
        defer fixture.deinit();
        try fixture.deliver(.ping, &.{}, 0);
        try std.testing.expectEqual(@as(usize, 0), (try fixture.response()).bytes.len);
        var unknown = wire.query(1);
        unknown[6] = 2;
        try fixture.deliver(.ping, &unknown, 1);
        try std.testing.expectEqual(@as(usize, 0), (try fixture.response()).bytes.len);
        if (!enabled) {
            const request = wire.query(2);
            try fixture.deliver(.ping, &request, 2);
            try std.testing.expectEqual(@as(usize, 0), (try fixture.response()).bytes.len);
        }
    }
}
test "legacy empty replies keep full parity and feedback retries suspend after three attempts" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    fixture.mature();
    try fixture.peer.tick(first + 5);
    var count: usize = 0;
    var query_id: u32 = 0;
    for (0..4) |_| {
        const response = try fixture.response();
        if (response.header.kind == .data_fec) count += 1 else if (response.header.kind == .ping) query_id = wire.decode(response.bytes).?.query;
    }
    try std.testing.expectEqual(@as(usize, 3), count);
    const state = policy.state(fixture.peer.encoder.?.frame);
    try std.testing.expect(state.feedback.pending);
    try fixture.deliver(.pong, &.{}, first + 6);
    try std.testing.expect(!state.feedback.reported);
    var ack: [arq.overhead]u8 = undefined;
    (arq.Header{ .conv = 42, .command = .ack, .window = 256, .timestamp = @truncate(first), .sequence = 0, .unacknowledged = 1 }).encode(&ack);
    try fixture.deliver(.data, &ack, first + 7);
    try std.testing.expectEqual(first + 35, feedback.next(fixture.peer, first + 7).?);
    try fixture.peer.tick(first + 35);
    const second = try fixture.response();
    const second_number = second.header.packet_number;
    try std.testing.expectEqual(query_id, wire.decode(second.bytes).?.query);
    try fixture.peer.tick(first + 65);
    const third = try fixture.response();
    try std.testing.expect(third.header.packet_number > second_number);
    try std.testing.expectEqual(query_id, wire.decode(third.bytes).?.query);
    try fixture.peer.tick(first + 95);
    try std.testing.expect(!state.feedback.pending);
    try std.testing.expect(feedback.next(fixture.peer, first + 95) == null);
    const report = wire.report(query_id, 0);
    try fixture.deliver(.pong, &report, first + 100);
    try std.testing.expect(state.feedback.ready(1, @truncate(first + 100)));
    const burst = wire.report(query_id, 3);
    try fixture.deliver(.pong, &burst, first + 101);
    try std.testing.expect(!state.feedback.ready(1, @truncate(first + 101)));
    try std.testing.expectEqual(@as(u8, 0), state.link.clean);
    try fixture.deliver(.pong, &report, first + 102);
    try std.testing.expectEqual(@as(u8, 3), state.feedback.remote_gap);
}
test "optional feedback preserves pending parity and key-confirmation packet budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    fixture.peer.keys.limits.packets = 3;
    var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    fixture.mature();
    try fixture.peer.tick(first + 5);
    try std.testing.expect(!policy.state(fixture.peer.encoder.?.frame).feedback.sent_any);
    for (0..3) |_| try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    try std.testing.expectEqual(@as(u32, 0), fixture.peer.keys.tx.epoch);
    try std.testing.expectEqual(@as(u64, 3), fixture.peer.keys.epoch_packets);
}
test "tampered and unmatched reports cannot enable directional spacing" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const state = policy.state(fixture.peer.encoder.?.frame);
    state.feedback.start(0, 0);
    const id = state.feedback.attempt(0, 30).?;
    const wrong = wire.report(id + 1, 0);
    try fixture.deliver(.pong, &wrong, 0);
    try std.testing.expect(!state.feedback.reported);
    var packet: [1280]u8 = undefined;
    const body = wire.report(id, 0);
    const sealed = try fixture.remote.seal(&packet, .pong, &body);
    var altered: [1280]u8 = undefined;
    @memcpy(altered[0..sealed.len], sealed);
    altered[crypto.wire.size + 13] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, fixture.peer.keys.open(fixture.endpoint.impl.plain, altered[0..sealed.len]));
    try std.testing.expect(!state.feedback.reported);
    _ = try fixture.peer.input(try fixture.peer.keys.open(fixture.endpoint.impl.plain, sealed));
    try std.testing.expect(state.feedback.ready(0, 0));
    try std.testing.expectError(error.Replay, fixture.peer.keys.open(fixture.endpoint.impl.plain, sealed));
}
test "authenticated clean feedback enables prompt spacing and a later burst resumes full output" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    fixture.mature();
    try fixture.peer.tick(first + 5);
    var id: u32 = 0;
    for (0..4) |_| {
        const response = try fixture.response();
        if (response.header.kind == .ping) id = wire.decode(response.bytes).?.query;
    }
    const clean = wire.report(id, 0);
    try fixture.deliver(.pong, &clean, first + 6);
    var ack: [arq.overhead]u8 = undefined;
    (arq.Header{ .conv = 42, .command = .ack, .window = 256, .timestamp = @truncate(first), .sequence = 0, .unacknowledged = 1 }).encode(&ack);
    try fixture.deliver(.data, &ack, first + 7);
    const next = first + 10;
    fixture.endpoint.impl.operation_now_ms = next;
    fixture.peer.session.current = @truncate(next);
    try fixture.peer.session.send("y");
    try fixture.peer.session.flush();
    try fixture.peer.tick(next + 5);
    for (0..2) |_| try std.testing.expectEqual(crypto.wire.Kind.data_fec, (try fixture.response()).header.kind);
    try std.testing.expect(fixture.peer.encoder.?.check(@truncate(next + 5)).? > @as(u32, @truncate(next + 5)));
    const burst = wire.report(id, 3);
    try fixture.deliver(.pong, &burst, next + 6);
    try std.testing.expectEqual(@as(u32, @truncate(next + 6)), fixture.peer.encoder.?.check(@truncate(next + 6)).?);
    try fixture.peer.tick(next + 7);
    const tail = try fixture.response();
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, tail.header.kind);
    try std.testing.expectEqual(@as(u8, 4), (try @import("../../../fec/packet.zig").Header.decode(tail.bytes)).index);
    try std.testing.expectEqual(@as(u8, 0), policy.state(fixture.peer.encoder.?.frame).link.clean);
}
test "feedback record numbers stay global across key updates without replacing retained epoch replies" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.initWithDatagrams(backend.io(), true, true);
    defer fixture.deinit();
    const first = wire.query(1);
    try fixture.deliver(.ping, &first, 0);
    _ = try fixture.response();
    try fixture.remote.updateKeys();
    const second = wire.query(2);
    try fixture.deliver(.ping, &second, 1);
    const epoch = try fixture.response();
    try std.testing.expectEqual(@as(usize, 0), epoch.bytes.len);
    try std.testing.expectEqual(@as(u32, 1), fixture.remote.confirmed_tx_epoch);
    const response = try fixture.response();
    try std.testing.expectEqual(@as(u8, 0), wire.decode(response.bytes).?.report.gap);
    try std.testing.expectEqual(@as(u64, 1), policy.state(fixture.peer.encoder.?.frame).feedback.highest_received);
    const retained = @import("../../key_updates/mod.zig").cachedReply(fixture.peer).?;
    try std.testing.expectEqual(@as(usize, crypto.wire.overhead), retained.len);
    try std.testing.expectEqual(crypto.wire.Kind.pong, (try crypto.wire.Header.decode(retained)).kind);
}
