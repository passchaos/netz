//! A normal progress wake is immediately followed by fresh state admission.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const runtime = support.runtime;
const Impl = @import("../owner.zig").Impl;
const Kind = enum { read, busy_read, datagram, close, write, public_poll };
const Mode = enum { ready, expired, cancelled, shutdown, reused };
const psk = [_]u8{0x42} ** 32;
const Probe = struct {
    var owner: *Impl = undefined;
    var endpoint: *runtime.Endpoint = undefined;
    var kind: Kind = undefined;
    var mode: Mode = undefined;
    var calls: usize = 0;
    var waits: usize = 0;
    var ns: i96 = 0;
    var deadline: std.Io.Clock.Timestamp = undefined;
    var timeout: std.Io.Timeout = undefined;
    var failed: bool = false;
    var original_now: *const fn (?*anyopaque, std.Io.Clock) std.Io.Timestamp = undefined;
    fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        if (clock != .awake) return original_now(userdata, clock);
        calls += 1;
        return .{ .nanoseconds = ns };
    }
    fn wait(_: ?*anyopaque, ptr: *const u32, _: u32, until: std.Io.Timeout) std.Io.Cancelable!void {
        const global = kind == .public_poll or !@import("../waiters/signals.zig").enabled(owner);
        if (global != (ptr == &owner.progress.raw)) {
            failed = true;
            return error.Canceled;
        }
        waits += 1;
        timeout = until;
        if (mode == .cancelled) return error.Canceled;
        if (mode == .shutdown) {
            endpoint.shutdown();
            return;
        }
        if (mode == .expired) ns = deadline.raw.nanoseconds + 1;
        var guard = owner.lock();
        defer guard.unlock();
        if (mode == .reused) owner.remove(42);
        const p = if (mode == .reused)
            owner.create(42, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, owner.options.parameters, owner.options.parameters, false) catch {
                failed = true;
                return error.Canceled;
            }
        else
            owner.peers.get(42).?;
        switch (kind) {
            .read, .busy_read, .public_poll => {
                @memcpy(p.pending[0..5], if (mode == .reused) "fresh" else "ready");
                p.end = 5;
                p.read_busy = mode == .reused;
            },
            .datagram => {
                _ = p.datagrams.?.push(if (mode == .reused) "fresh" else "ready") catch {
                    failed = true;
                    return error.Canceled;
                };
                if (mode == .reused) p.datagrams.?.readerState().waiters = 1;
            },
            .close => p.status = .draining,
            .write => if (mode == .reused) {
                p.write_busy = true;
            },
        }
    }
};
const Result = struct {
    failure: ?anyerror = null,
    bytes: [8]u8 = @splat(0xaa),
    count: usize = 0,
    committed: usize = 0,
    clocks: usize = 0,
    pending: usize = 0,
    readers: u32 = 0,
    read_busy: bool = false,
    write_busy: bool = false,
};
fn exercise(kind: Kind, mode: Mode) !Result {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, support.options(false, true, kind == .datagram));
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    if (kind == .busy_read) p.read_busy = true;
    if (kind == .close) p.local_closing = true;
    if (kind == .write) try connection.setWriteRateLimit(.{ .bytes_per_second = 1, .burst_bytes = 4 });
    // A different reader owns the socket. Its progress wake is replaced by a
    // deterministic callback, including providers that wake normally on expiry.
    try std.testing.expect(endpoint.impl.receive_mutex.tryLock());
    defer endpoint.impl.receive_mutex.unlock(io);
    var table = io.vtable.*;
    Probe.original_now = table.now;
    Probe.owner = endpoint.impl;
    Probe.endpoint = &endpoint;
    Probe.kind = kind;
    Probe.mode = mode;
    Probe.calls = 0;
    Probe.waits = 0;
    Probe.failed = false;
    Probe.ns = std.Io.Clock.awake.now(io).nanoseconds;
    Probe.deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = Probe.ns + std.time.ns_per_s } };
    table.now = Probe.now;
    table.futexWait = Probe.wait;
    endpoint.impl.io = .{ .userdata = io.userdata, .vtable = &table };
    defer endpoint.impl.io = io;
    var result: Result = .{};
    switch (kind) {
        .read, .busy_read => result.count = connection.readWithDeadline(&result.bytes, Probe.deadline) catch |err| captured: {
            result.failure = err;
            break :captured 0;
        },
        .datagram => result.count = connection.readDatagramWithDeadline(&result.bytes, Probe.deadline) catch |err| captured: {
            result.failure = err;
            break :captured 0;
        },
        .close => connection.closeWithDeadline(Probe.deadline) catch |err| {
            result.failure = err;
        },
        .write => connection.writeWithDeadline("abcdefgh", &result.committed, Probe.deadline) catch |err| {
            result.failure = err;
        },
        .public_poll => _ = endpoint.poll(Probe.deadline) catch |err| captured: {
            result.failure = err;
            break :captured null;
        },
    }
    result.clocks = Probe.calls;
    try std.testing.expect(!Probe.failed);
    try std.testing.expectEqual(@as(usize, 1), Probe.waits);
    switch (Probe.timeout) {
        .deadline => |until| {
            try std.testing.expectEqual(std.Io.Clock.awake, until.clock);
            try std.testing.expect(until.raw.nanoseconds <= Probe.deadline.raw.nanoseconds);
        },
        else => return error.WrongWaitDeadline,
    }
    if (endpoint.impl.peers.get(42)) |current| {
        result.pending = if (current.datagrams) |*queue| queue.len else current.end - current.start;
        result.read_busy = current.read_busy;
        result.write_busy = current.write_busy;
        if (current.datagrams) |*queue| {
            result.readers = queue.readerState().waiters;
            queue.readerState().waiters = 0;
        }
        current.read_busy = false;
        current.write_busy = false;
    }
    return result;
}

test "connection progress wake uses the next state admission for a fresh deadline check" {
    for ([_]Kind{ .read, .busy_read, .datagram, .close }) |kind| {
        const result = try exercise(kind, .ready);
        try std.testing.expectEqual(@as(?anyerror, null), result.failure);
        if (kind != .close) try std.testing.expectEqualStrings("ready", result.bytes[0..result.count]);
        try std.testing.expectEqual(@as(usize, if (kind == .close) 3 else 2), result.clocks);
    }
}
test "expired progress wakes preserve ready bytes and release direction and reader ownership" {
    for ([_]Kind{ .read, .busy_read, .datagram, .close, .public_poll }) |kind| {
        const result = try exercise(kind, .expired);
        try std.testing.expectEqual(@as(?anyerror, error.Timeout), result.failure);
        try std.testing.expectEqual(@as([8]u8, @splat(0xaa)), result.bytes);
        try std.testing.expect(!result.read_busy and !result.write_busy);
        try std.testing.expectEqual(@as(u32, 0), result.readers);
        if (kind != .close) try std.testing.expect(result.pending > 0);
        if (kind == .public_poll) try std.testing.expectEqual(@as(usize, 2), result.clocks);
    }
}
test "cancelled shutdown and reused instances interrupt progress reentry without consuming replacement data" {
    for ([_]Kind{ .read, .busy_read, .datagram }) |kind| for ([_]Mode{ .cancelled, .shutdown, .reused }) |mode| {
        const result = try exercise(kind, mode);
        const expected: anyerror = switch (mode) {
            .cancelled => error.Canceled,
            .shutdown => error.EndpointClosed,
            .reused => error.ConnectionClosed,
            else => unreachable,
        };
        try std.testing.expectEqual(@as(?anyerror, expected), result.failure);
        try std.testing.expectEqual(@as([8]u8, @splat(0xaa)), result.bytes);
        if (mode == .reused) {
            try std.testing.expect(result.pending > 0);
            if (kind == .datagram) try std.testing.expectEqual(@as(u32, 1), result.readers) else try std.testing.expect(result.read_busy);
        } else try std.testing.expectEqual(@as(u32, 0), result.readers);
    };
}
test "rate waits preserve their committed prefix across expired cancelled closed and reused reentry" {
    for ([_]Mode{ .expired, .cancelled, .shutdown, .reused }) |mode| {
        const result = try exercise(.write, mode);
        const expected: anyerror = switch (mode) {
            .expired => error.Timeout,
            .cancelled => error.Canceled,
            .shutdown => error.EndpointClosed,
            .reused => error.ConnectionClosed,
            else => unreachable,
        };
        try std.testing.expectEqual(@as(?anyerror, expected), result.failure);
        try std.testing.expectEqual(@as(usize, 4), result.committed);
        try std.testing.expectEqual(mode == .reused, result.write_busy);
    }
}
