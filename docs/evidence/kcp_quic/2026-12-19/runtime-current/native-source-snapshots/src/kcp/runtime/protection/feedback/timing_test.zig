//! Short RTT retains authenticated eligibility without unnecessary queries.
const std = @import("std");
const support = @import("../../rates/test_support.zig");
const crypto = @import("../../../crypto/mod.zig");
const arq = @import("../../../wire.zig");
const policy = @import("../../../fec/policy.zig");
const feedback = @import("mod.zig");
const wire = @import("wire.zig");
const Fixture = @import("support.zig").Fixture;
test "clean authenticated ACK progress qualifies below the FEC group age" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture = try Fixture.init(backend.io(), true);
    defer fixture.deinit();
    const peer = fixture.peer;
    const base = fixture.endpoint.impl.operation_now_ms;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 2;
    peer.session.rtt_variance = 1;
    var ack: [arq.overhead]u8 = undefined;
    for (0..32) |i| {
        const sent_at = base + i * 3;
        fixture.endpoint.impl.operation_now_ms = sent_at;
        peer.session.current = @truncate(sent_at);
        try peer.session.send("x");
        try peer.session.flush();
        (arq.Header{ .conv = 42, .command = .ack, .window = 256, .timestamp = @truncate(sent_at), .sequence = @intCast(i), .unacknowledged = @intCast(i + 1) }).encode(&ack);
        try fixture.deliver(.data, &ack, sent_at + 2);
    }
    const state = policy.state(peer.encoder.?.frame);
    try std.testing.expectEqual(@as(u8, 32), state.link.clean);
    try std.testing.expect(state.link.ready(@truncate(base + 95)));
    try std.testing.expectEqual(@as(usize, 0), peer.session.pendingSend());
    try std.testing.expect(peer.session.smoothed_rtt <= peer.encoder.?.config.max_group_age_ms);
}
test "ineligible or policy-disabled parity groups do not spend query traffic" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const Mode = enum { delivered, zero_rtt, unsampled, unknown, unstable, full_wave, minimum_policy, gap_policy };
    var unexpected_queries: usize = 0;
    for ([_]Mode{ .delivered, .zero_rtt, .unsampled, .unknown, .unstable, .full_wave, .minimum_policy, .gap_policy }) |mode| {
        var options = support.options(true, false, false);
        if (mode == .minimum_policy) options.fec_policy.min_parity_data_shards = 2;
        if (mode == .gap_policy) {
            options.parameters.fec_parity = 3;
            options.fec_policy.max_group_age_ms = 20;
            options.fec_policy.skip_parity_gap_ms = 10;
        }
        var fixture = try Fixture.initWithOptions(backend.io(), options);
        defer fixture.deinit();
        var connection: support.runtime.Connection = .{ .owner = fixture.endpoint.impl, .id = 42, .instance = fixture.peer.instance };
        _ = try connection.sendWithTimeout("x", .fromSeconds(1));
        const first: u64 = fixture.peer.encoder.?.first_at.?;
        fixture.mature();
        const state = policy.state(fixture.peer.encoder.?.frame);
        var at: u32 = @truncate(first + 5);
        switch (mode) {
            .delivered => fixture.peer.encoder.?.acknowledge(1),
            .zero_rtt => {
                fixture.peer.session.smoothed_rtt = 0;
                fixture.peer.session.rtt_variance = 0;
            },
            .unsampled => fixture.peer.session.rtt_sampled = false,
            .unknown => state.acknowledged.known = false,
            .unstable => fixture.peer.session.rtt_variance = 6,
            .full_wave => {
                try fixture.peer.session.send("y");
                try fixture.peer.session.flush();
                try std.testing.expectEqual(@as(usize, 2), fixture.peer.encoder.?.count);
            },
            .minimum_policy => try std.testing.expectEqual(@as(u8, 2), state.policy.min_parity_data_shards),
            .gap_policy => {
                fixture.endpoint.impl.operation_now_ms = first + 10;
                fixture.peer.session.current = @truncate(first + 10);
                try fixture.peer.session.send("y");
                try fixture.peer.session.flush();
                try std.testing.expectEqual(@as(usize, 2), fixture.peer.encoder.?.count);
                try std.testing.expectEqual(@as(u32, 10), state.last_gap_ms);
                at = @truncate(first + 15);
            },
        }
        feedback.tick(fixture.peer, at);
        if (state.feedback.pending or state.feedback.sent_any) {
            unexpected_queries += 1;
            std.debug.print("unexpected feedback query for {s}\n", .{@tagName(mode)});
        }
    }
    try std.testing.expectEqual(@as(usize, 0), unexpected_queries);
}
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
