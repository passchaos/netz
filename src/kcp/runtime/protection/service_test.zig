//! Real authenticated UDP default-FEC service adapts clean parity and recovers loss.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const runtime = support.runtime;
const crypto = @import("../../crypto/mod.zig");
const fec = @import("../../fec/mod.zig");
const policy = @import("../../fec/policy.zig");
const parity = @import("../../fec/parity/mod.zig");
const Output = @import("../../session.zig").Output;
const types = @import("../types.zig");

const Counter = struct {
    base: Output,
    data: usize = 0,
    parity: usize = 0,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        const header = try fec.packet.Header.decode(bytes);
        if (header.index < header.data) self.data += 1 else self.parity += 1;
        try self.base.send(self.base.context, bytes);
    }
    fn reset(self: *@This()) void {
        self.data = 0;
        self.parity = 0;
    }
};

const Drop = struct {
    var base: *const std.Io.VTable = undefined;
    var remaining: usize = 0;
    var dropped: usize = 0;
    var drop_pings: bool = false;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (Drop.remaining > 0) {
                    Drop.remaining -= 1;
                    Drop.dropped += 1;
                    return .{ null, 1 };
                }
                if (Drop.drop_pings and header.kind == .ping) return .{ null, 1 };
            } else |_| {}
        }
        return Drop.base.netSend(userdata, handle, messages, flags);
    }
};

const Exchange = struct {
    endpoint: *runtime.Endpoint,
    conn: *runtime.Connection,
    payload: []const u8,
    fn run(self: *@This()) anyerror!void {
        const received = try support.allocator.alloc(u8, self.payload.len);
        defer support.allocator.free(received);
        var used: usize = 0;
        while (used < received.len) {
            const n = try self.conn.readWithTimeout(received[used..], .fromSeconds(5));
            if (n == 0) return error.EarlyEof;
            used += n;
        }
        try std.testing.expectEqualSlices(u8, self.payload, received);
        var committed: usize = 0;
        try self.conn.writeWithDeadline(received, &committed, types.deadline(self.endpoint.impl.io, .fromSeconds(5)));
        try std.testing.expectEqual(received.len, committed);
        const io = self.endpoint.impl.io;
        const until = types.nowNs(io) + 5 * std.time.ns_per_s;
        while (true) {
            var guard = self.endpoint.impl.lock();
            const peer = try self.endpoint.impl.peerInstance(self.conn.id, self.conn.instance);
            const pending = peer.session.pendingSend();
            guard.unlock();
            if (pending == 0) return;
            if (types.nowNs(io) >= until) return error.EchoNotDrained;
            _ = self.endpoint.impl.poll(types.deadline(io, .fromMilliseconds(1))) catch |err| switch (err) {
                error.Timeout => {},
                else => return err,
            };
        }
    }
};

fn roundTrip(pair: *support.Pair, payload: []const u8) !void {
    const io = pair.client.impl.io;
    var exchange: Exchange = .{ .endpoint = &pair.server, .conn = &pair.incoming, .payload = payload };
    var task = try std.Io.concurrent(io, Exchange.run, .{&exchange});
    errdefer task.cancel(io) catch {};
    var committed: usize = 0;
    try pair.outgoing.writeWithDeadline(payload, &committed, types.deadline(io, .fromSeconds(5)));
    try std.testing.expectEqual(payload.len, committed);
    const echoed = try support.allocator.alloc(u8, payload.len);
    defer support.allocator.free(echoed);
    var used: usize = 0;
    while (used < echoed.len) {
        const n = try pair.outgoing.readWithTimeout(echoed[used..], .fromSeconds(5));
        if (n == 0) return error.EarlyEof;
        used += n;
    }
    try std.testing.expectEqualSlices(u8, payload, echoed);
    try task.await(io);
}

fn service(pair: *support.Pair, milliseconds: u64) !void {
    const io = pair.client.impl.io;
    const until = types.nowNs(io) + milliseconds * std.time.ns_per_ms;
    while (types.nowNs(io) < until) {
        _ = pair.client.poll(types.deadline(io, .fromMilliseconds(1))) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
        _ = pair.server.poll(types.deadline(io, .fromMilliseconds(1))) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
    }
}

fn cleanReady(pair: *support.Pair) !bool {
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = policy.state(peer.encoder.?.frame);
    return state.partial.clean >= 32 and state.feedback.clean_valid and state.feedback.remote_gap < 2;
}

fn retransmissions(pair: *support.Pair) !u64 {
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    return peer.session.stats.timeout_retransmits + peer.session.stats.fast_retransmits;
}

fn adaptiveEligible(pair: *support.Pair) !bool {
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const now: u32 = @truncate(types.nowNs(pair.client.impl.io) / std.time.ns_per_ms);
    return parity.partialEligible(&peer.encoder.?, policy.state(peer.encoder.?.frame), now);
}

test "default FEC service reduces clean parity, restores full parity after loss and recovers data" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, true, false);
    options.parameters.fec_data = 10;
    options.parameters.fec_parity = 3;
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    options.congestion_control = false;
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    var counter: Counter = .{ .base = undefined };
    {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        counter.base = peer.encoder.?.output;
        peer.encoder.?.output = .{ .context = &counter, .send = Counter.emit };
    }
    defer {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        if (pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance)) |peer| {
            peer.encoder.?.output = counter.base;
        } else |_| {}
    }

    const warmup = [_]u8{0x33} ** 524288;
    var qualified = false;
    for (0..4) |_| {
        counter.reset();
        try roundTrip(&pair, &warmup);
        try service(&pair, 5);
        if (try cleanReady(&pair)) {
            qualified = true;
            break;
        }
    }
    try std.testing.expect(qualified);

    counter.reset();
    try roundTrip(&pair, &warmup);
    try std.testing.expect(counter.data > 80);
    try std.testing.expect(counter.parity * 4 <= counter.data);

    const original_io = pair.client.impl.socket.io;
    Drop.base = io.vtable;
    Drop.remaining = 4;
    Drop.dropped = 0;
    Drop.drop_pings = true;
    var table = io.vtable.*;
    table.netSend = Drop.send;
    pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    const before_retransmits = try retransmissions(&pair);
    const loss_payload = [_]u8{0x5a} ** 8192;
    const loss_result = roundTrip(&pair, &loss_payload);
    try loss_result;
    try std.testing.expectEqual(@as(usize, 4), Drop.dropped);
    try std.testing.expect((try retransmissions(&pair)) > before_retransmits);
    try service(&pair, 60);
    try std.testing.expect(!(try adaptiveEligible(&pair)));

    const mss = blk: {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        break :blk peer.session.mss();
    };
    const recovery_payload = try support.allocator.alloc(u8, 10 * mss);
    defer support.allocator.free(recovery_payload);
    @memset(recovery_payload, 0x77);
    counter.reset();
    const recovery_result = roundTrip(&pair, recovery_payload);
    Drop.drop_pings = false;
    pair.client.impl.socket.io = original_io;
    try recovery_result;
    try std.testing.expectEqual(@as(usize, 10), counter.data);
    try std.testing.expectEqual(@as(usize, 3), counter.parity);
}
