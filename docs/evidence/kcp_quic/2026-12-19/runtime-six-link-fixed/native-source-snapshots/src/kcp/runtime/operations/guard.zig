//! Direction ownership carries the already admitted state guard into the caller.
const std = @import("std");
const Connection = @import("../connection.zig").Connection;
const Guard = @import("../../../internal/mutex_guard.zig").Guard;
pub const Direction = enum { read, write };
pub inline fn acquire(connection: *Connection, direction: Direction, deadline: std.Io.Clock.Timestamp) !Guard {
    while (true) {
        var guard = try connection.owner.lockBefore(deadline);
        const p = connection.owner.peerInstance(connection.id, connection.instance) catch |err| {
            guard.unlock();
            return err;
        };
        const busy = switch (direction) {
            .read => &p.read_busy,
            .write => &p.write_busy,
        };
        if (!busy.*) {
            busy.* = true;
            return guard;
        }
        const generation = connection.owner.generation;
        _ = try connection.owner.pollAdmitted(&guard, deadline, generation, null, .{ .id = connection.id, .instance = connection.instance });
    }
}

pub inline fn next(first: *Guard, connection: *Connection, deadline: std.Io.Clock.Timestamp) !*Guard {
    if (!first.active) first.* = try connection.owner.lockBefore(deadline);
    return first;
}

pub fn release(connection: *Connection, direction: Direction) void {
    var guard = connection.owner.lock();
    defer guard.unlock();
    const p = connection.owner.peers.get(connection.id) orelse return;
    if (p.instance != connection.instance) return;
    switch (direction) {
        .read => p.read_busy = false,
        .write => p.write_busy = false,
    }
    connection.owner.changedPeer(p);
}
