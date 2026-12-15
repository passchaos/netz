//! Datagram validation, selective acknowledgments and ordered receive delivery.
const std = @import("std");
const wire = @import("wire.zig");
const state = @import("state.zig");

pub fn input(k: anytype, packet: []const u8) !void {
    // Validate the complete datagram before changing state; malformed suffixes
    // must not acknowledge or deliver a valid-looking prefix.
    if (packet.len < wire.overhead) return error.TruncatedPacket;
    var offset: usize = 0;
    var ack_count: usize = 0;
    while (offset < packet.len) {
        const h = try wire.Header.decode(packet[offset..]);
        if (h.conv != k.conv) return error.ConversationMismatch;
        if (wire.diff(h.unacknowledged, k.send_next) > 0) return error.InvalidAcknowledgment;
        if (h.length > packet.len - offset - wire.overhead or
            (h.command != .push and (h.length != 0 or h.fragment != 0)) or
            (h.command == .push and h.fragment >= 128)) return error.InvalidLength;
        if (h.command == .push) ack_count += 1;
        offset += wire.overhead + h.length;
    }
    if (ack_count > k.config.max_pending_acks -| k.acks.items.len) return error.AckQueueFull;
    try k.acks.ensureUnusedCapacity(k.allocator, ack_count);
    const previous_una = k.send_una;
    var max_ack: ?u32 = null;
    var latest_timestamp: u32 = 0;
    offset = 0;
    while (offset < packet.len) {
        const h = try wire.Header.decode(packet[offset..]);
        const data = packet[offset + wire.overhead ..][0..h.length];
        k.remote_window = h.window;
        var count: usize = 0;
        for (k.send_buffer.items) |s| {
            if (wire.diff(h.unacknowledged, s.sequence) <= 0) break;
            count += 1;
        }
        state.discard(&k.send_buffer, k.allocator, count);
        state.shrink(k);
        switch (h.command) {
            .ack => {
                const rtt = wire.diff(k.current, h.timestamp);
                if (rtt >= 0) state.updateRtt(k, @intCast(rtt));
                for (k.send_buffer.items, 0..) |s, i| {
                    if (s.sequence == h.sequence) {
                        k.allocator.free(s.data);
                        _ = k.send_buffer.orderedRemove(i);
                        break;
                    }
                    if (wire.diff(h.sequence, s.sequence) < 0) break;
                }
                state.shrink(k);
                if (max_ack == null or (wire.diff(h.sequence, max_ack.?) > 0 and wire.diff(h.timestamp, latest_timestamp) > 0)) {
                    max_ack = h.sequence;
                    latest_timestamp = h.timestamp;
                }
            },
            .push => {
                if (wire.diff(h.sequence, k.receive_next +% k.config.receive_window) < 0) {
                    if (wire.diff(h.sequence, k.receive_next) >= 0) {
                        var i = k.receive_buffer.items.len;
                        while (i > 0 and wire.diff(h.sequence, k.receive_buffer.items[i - 1].sequence) < 0) : (i -= 1) {}
                        if (i == 0 or k.receive_buffer.items[i - 1].sequence != h.sequence) {
                            const owned = try k.allocator.dupe(u8, data);
                            errdefer k.allocator.free(owned);
                            try k.receive_buffer.insert(k.allocator, i, .{ .data = owned, .sequence = h.sequence, .fragment = h.fragment });
                        }
                    }
                    if (h.sequence != k.receive_next) k.reordered_input = true;
                    k.acks.appendAssumeCapacity(.{ .sequence = h.sequence, .timestamp = h.timestamp });
                    try state.promote(k);
                }
            },
            .window_ask => k.probe |= 2,
            .window_tell => {},
        }
        offset += wire.overhead + h.length;
    }
    if (max_ack) |sn| {
        if (wire.diff(sn, k.send_una) >= 0 and wire.diff(sn, k.send_next) < 0) {
            for (k.send_buffer.items) |*s| {
                if (wire.diff(sn, s.sequence) < 0) break;
                if (sn != s.sequence and wire.diff(latest_timestamp, s.timestamp) >= 0) s.fast_acks +|= 1;
            }
        }
    }
    if (wire.diff(k.send_una, previous_una) > 0 and k.cwnd < k.remote_window) {
        const mss = k.mss();
        if (k.cwnd < k.ssthresh) {
            k.cwnd += 1;
            k.increment += mss;
        } else {
            k.increment = @max(k.increment, mss);
            k.increment += @as(u64, mss) * mss / k.increment + mss / 16;
            if ((@as(u64, k.cwnd) + 1) * mss <= k.increment) k.cwnd = @intCast((k.increment + mss - 1) / mss);
        }
        if (k.cwnd > k.remote_window) {
            k.cwnd = k.remote_window;
            k.increment = @as(u64, k.remote_window) * mss;
        }
    }
}
