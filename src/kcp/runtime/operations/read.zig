//! Ready reads retain their ordinary branches before transferring admission.
const std = @import("std");
const Connection = @import("../connection.zig").Connection;
const guards = @import("guard.zig");
test {
    _ = @import("read_release_test.zig");
}
pub inline fn run(connection: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp) !usize {
    if (out.len == 0) return 0;
    var first = try guards.acquire(connection, .read, deadline);
    var owned = true;
    defer if (owned) guards.release(connection, .read);
    defer first.unlock();
    const shared = connection.owner.peers.count() > 1 or connection.owner.receive_mutex.state.load(.acquire) != .unlocked;
    return if (shared) loop(true, connection, out, deadline, &first, &owned) else loop(false, connection, out, deadline, &first, &owned);
}
fn complete(connection: *Connection, peer: *@import("../peer.zig").Peer, owned: *bool) void {
    // Consumption and direction release are one state-locked publication.
    // Waiting readers can observe both only after this same guard is unlocked.
    peer.read_busy = false;
    owned.* = false;
    connection.owner.changedPeer(peer);
}
fn loop(comptime transfer: bool, connection: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp, first: *@import("../../../internal/mutex_guard.zig").Guard, owned: *bool) !usize {
    while (true) {
        const guard = try guards.next(first, connection, deadline);
        const generation = connection.owner.generation;
        var polling = false;
        {
            defer if (!transfer or !polling) guard.unlock();
            const peer = try connection.owner.peerInstance(connection.id, connection.instance);
            if (peer.start < peer.end) {
                defer peer.reschedule(connection.owner.operation_now_ms);
                const count = @min(out.len, peer.end - peer.start);
                @memcpy(out[0..count], peer.pending[peer.start..][0..count]);
                peer.start += count;
                complete(connection, peer, owned);
                return count;
            }
            if (peer.session.peekSize()) |size| {
                defer peer.reschedule(connection.owner.operation_now_ms);
                if (!peer.local.stream or out.len >= size) {
                    const count = try peer.session.recv(out);
                    peer.rx_bytes += count;
                    if (count > 0 or !peer.local.stream) {
                        complete(connection, peer, owned);
                        return count;
                    }
                    connection.owner.changedPeer(peer);
                    continue;
                }
                peer.end = try peer.session.recv(peer.pending);
                peer.start = 0;
                peer.rx_bytes += peer.end;
                const count = @min(out.len, peer.end);
                @memcpy(out[0..count], peer.pending[0..count]);
                peer.start = count;
                complete(connection, peer, owned);
                return count;
            }
            if (peer.reason == .graceful and peer.remote_final != null and peer.rx_bytes >= peer.remote_final.?) {
                complete(connection, peer, owned);
                return 0;
            }
            if (peer.status == .draining) return error.ConnectionClosed;
            if (transfer) polling = true;
        }
        // No I/O or unlocked wait occurs between admission and this transfer.
        _ = if (transfer)
            try connection.owner.pollAdmitted(first, deadline, generation, null, .{ .id = connection.id, .instance = connection.instance })
        else
            try connection.owner.pollOperationAfter(deadline, generation, null);
    }
}
