//! Stable-link partial groups batch up to a bounded ACK/retention deadline.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");
const policy = @import("../../fec/policy.zig");
const feedback = @import("feedback/mod.zig");
const feedback_wire = @import("feedback/wire.zig");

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

const Fixture = struct {
    endpoint: support.runtime.Endpoint = undefined,
    peer: *@import("../peer.zig").Peer = undefined,
    connection: support.runtime.Connection = undefined,
    table: std.Io.VTable = undefined,
    fn init(self: *Fixture, io: std.Io) !void {
        const options = support.options(true, false, false);
        self.endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
        errdefer self.endpoint.deinit();
        self.peer = try self.endpoint.impl.create(42, self.endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
        self.connection = .{ .owner = self.endpoint.impl, .id = 42, .instance = self.peer.instance };
        Count.base = io.vtable;
        Count.fec_packets = 0;
        self.table = io.vtable.*;
        self.table.netSend = Count.send;
        self.endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &self.table };
        self.peer.session.rtt_sampled = true;
        self.peer.session.smoothed_rtt = 20;
        self.peer.session.rtt_variance = 0;
        const state = policy.state(self.peer.encoder.?.frame);
        state.link = .{ .clean = 2, .last_ack_at = @truncate(self.endpoint.impl.operation_now_ms) };
        state.partial.clean = 2;
        state.partial.last_at = @truncate(self.endpoint.impl.operation_now_ms);
    }
    fn deinit(self: *Fixture) void {
        self.endpoint.deinit();
    }
};

test "stable partial group defers parity and falls back at the ACK deadline" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try fixture.peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try std.testing.expectEqual(@as(?u32, @truncate(first + 25)), fixture.peer.encoder.?.check(@truncate(first + 5)));
    try fixture.peer.tick(first + 24);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try fixture.peer.tick(first + 25);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
    try std.testing.expect(fixture.peer.encoder.?.check(@truncate(first + 25)) == null);
}

test "delivered partial group batches until the retention bound and emits one parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try fixture.peer.tick(first + 5);
    const state = policy.state(fixture.peer.encoder.?.frame);
    const end = state.acknowledged.end.?;
    fixture.peer.encoder.?.acknowledgeLink(end, true, @truncate(first + 10));
    try fixture.peer.tick(first + 25);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try std.testing.expectEqual(@as(?u32, @truncate(first + 75)), fixture.peer.encoder.?.check(@truncate(first + 25)));
    try fixture.peer.tick(first + 74);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try fixture.peer.tick(first + 75);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
    try std.testing.expect(fixture.peer.encoder.?.check(@truncate(first + 75)) == null);
}

test "new data in a deferred group recomputes the ACK deadline and batches" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try fixture.peer.tick(first + 5);
    const next = first + 10;
    fixture.endpoint.impl.operation_now_ms = next;
    fixture.peer.session.current = @truncate(next);
    try fixture.peer.session.send("y");
    try fixture.peer.session.flush();
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 2), fixture.peer.encoder.?.count);
    try fixture.peer.tick(next);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    const state = policy.state(fixture.peer.encoder.?.frame);
    try std.testing.expectEqual(@as(?u32, @truncate(first + 35)), fixture.peer.encoder.?.check(@truncate(next)));
    fixture.peer.encoder.?.acknowledgeLink(state.acknowledged.end.?, true, @truncate(first + 20));
    try fixture.peer.tick(first + 35);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(?u32, @truncate(first + 75)), fixture.peer.encoder.?.check(@truncate(first + 35)));
    try fixture.peer.tick(first + 75);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
}

test "retransmission and multi-gap clear deferral while a single gap preserves it" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try fixture.peer.tick(first + 5);
    fixture.peer.session.stats.timeout_retransmits += 1;
    try fixture.peer.tick(first + 10);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
    try std.testing.expect(policy.state(fixture.peer.encoder.?.frame).defer_at == null);

    var second: Fixture = .{};
    try second.init(backend.io());
    defer second.deinit();
    _ = try second.connection.sendWithTimeout("x", .fromSeconds(1));
    const start: u64 = second.peer.encoder.?.first_at.?;
    try second.peer.tick(start + 5);
    const state = policy.state(second.peer.encoder.?.frame);
    state.feedback.start(0, @truncate(start));
    const id = state.feedback.attempt(@truncate(start), 30).?;
    feedback.report(second.peer, &feedback_wire.report(id, 2), @truncate(start + 6));
    try std.testing.expectEqual(@as(u8, 2), state.feedback.remote_gap);
    try std.testing.expect(state.defer_at == null);
    try second.peer.tick(start + 6);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), second.peer.encoder.?.count);

    var third: Fixture = .{};
    try third.init(backend.io());
    defer third.deinit();
    _ = try third.connection.sendWithTimeout("x", .fromSeconds(1));
    const begin: u64 = third.peer.encoder.?.first_at.?;
    try third.peer.tick(begin + 5);
    const single = policy.state(third.peer.encoder.?.frame);
    single.feedback.start(0, @truncate(begin));
    const single_id = single.feedback.attempt(@truncate(begin), 30).?;
    feedback.report(third.peer, &feedback_wire.report(single_id, 1), @truncate(begin + 6));
    try std.testing.expectEqual(@as(u8, 1), single.feedback.remote_gap);
    try std.testing.expect(single.defer_at != null);
    const before = Count.fec_packets;
    try third.peer.tick(begin + 6);
    try std.testing.expectEqual(before, Count.fec_packets);
    try std.testing.expect(single.defer_at != null);
}

test "multi-gap links batch deferred groups with full configured parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    const state = policy.state(fixture.peer.encoder.?.frame);
    state.feedback.remote_gap = 2;
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try fixture.peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try std.testing.expect(state.defer_at != null);
    try fixture.peer.tick(first + 25);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
}

test "multiple unacknowledged records retain full configured parity at the deadline" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    const next = first + 10;
    fixture.endpoint.impl.operation_now_ms = next;
    fixture.peer.session.current = @truncate(next);
    try fixture.peer.session.send("y");
    try fixture.peer.session.flush();
    try fixture.peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try fixture.peer.tick(first + 35);
    try std.testing.expectEqual(@as(usize, 4), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
}

test "low-RTT delivered partial group leaves retention safety before parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    fixture.peer.session.smoothed_rtt = 0;
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    const state = policy.state(fixture.peer.encoder.?.frame);
    fixture.peer.encoder.?.acknowledgeLink(state.acknowledged.end.?, true, @truncate(first));
    try fixture.peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try std.testing.expectEqual(@as(?u32, @truncate(first + 95)), fixture.peer.encoder.?.check(@truncate(first + 5)));
}

test "retention bound prevents deferral when RTT consumes the retention budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var fixture: Fixture = .{};
    try fixture.init(backend.io());
    defer fixture.deinit();
    fixture.peer.session.smoothed_rtt = 120;
    _ = try fixture.connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = fixture.peer.encoder.?.first_at.?;
    try fixture.peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.peer.encoder.?.count);
    try std.testing.expect(policy.state(fixture.peer.encoder.?.frame).defer_at == null);
}
