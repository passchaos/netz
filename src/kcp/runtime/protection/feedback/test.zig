const std = @import("std");
const support = @import("../../rates/test_support.zig");
const crypto = @import("../../../crypto/mod.zig");
const arq = @import("../../../wire.zig");
const policy = @import("../../../fec/policy.zig");
const feedback = @import("mod.zig");
const wire = @import("wire.zig");
const Fixture = @import("support.zig").Fixture;
test {
    _ = @import("timing_test.zig");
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
    for (0..20) |_| try fixture.deliver(.pong, &.{}, 1);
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
test "reordered authenticated records do not report loss" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const request = wire.query(1);
    try fixture.deliver(.ping, &request, 0);
    _ = try fixture.response();
    var packet: [1280]u8 = undefined;
    const delayed = try fixture.remote.seal(&packet, .pong, &.{});
    var sealed: [20][1280]u8 = undefined;
    var lengths: [20]usize = undefined;
    for (&sealed, &lengths) |*slot, *len| {
        const bytes = try fixture.remote.seal(slot, .pong, &.{});
        len.* = bytes.len;
    }
    fixture.endpoint.impl.operation_now_ms = 1;
    _ = try fixture.peer.input(try fixture.peer.keys.open(fixture.endpoint.impl.plain, sealed[3][0..lengths[3]]));
    for (0..20) |i| {
        if (i == 3) continue;
        fixture.endpoint.impl.operation_now_ms = 1;
        _ = try fixture.peer.input(try fixture.peer.keys.open(fixture.endpoint.impl.plain, sealed[i][0..lengths[i]]));
    }
    fixture.endpoint.impl.operation_now_ms = 1;
    _ = try fixture.peer.input(try fixture.peer.keys.open(fixture.endpoint.impl.plain, delayed));
    const fresh = wire.query(2);
    try fixture.deliver(.ping, &fresh, 2);
    const response = try fixture.response();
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
    try std.testing.expectEqual(@as(u16, 0), fixture.peer.keys.tx.epoch);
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
    try std.testing.expectEqual(@as(u16, 1), fixture.remote.confirmed_tx_epoch);
    const response = try fixture.response();
    try std.testing.expectEqual(@as(u8, 0), wire.decode(response.bytes).?.report.gap);
    try std.testing.expectEqual(@as(u64, 1), policy.state(fixture.peer.encoder.?.frame).feedback.highest_received);
    const retained = @import("../../key_updates/mod.zig").cachedReply(fixture.peer).?;
    const retained_header = try crypto.wire.Header.decode(retained);
    try std.testing.expectEqual(crypto.wire.overheadFor(retained_header.compact), retained.len);
    try std.testing.expectEqual(crypto.wire.Kind.pong, retained_header.kind);
}
