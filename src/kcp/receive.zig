//! Datagram validation, selective acknowledgments and ordered receive delivery.
const std = @import("std");
const wire = @import("wire.zig");
const state = @import("state.zig");
const acknowledgments = @import("receive/ack.zig");
const adaptive = @import("congestion/adaptive.zig");
const recovery = @import("congestion/recovery.zig");
const compact = @import("receive/compact_acks.zig");

fn grow(k: anytype, sample: ?recovery.Sample) void {
    if (k.cwnd >= k.remote_window or !adaptive.allowAckGrowth(k)) return;
    const mss = k.mss();
    if (k.cwnd < k.ssthresh) {
        if (adaptive.delayExit(k, sample)) {
            adaptive.exitSlowStart(k, mss);
        } else {
            k.cwnd += 1;
            k.increment += mss;
        }
    } else {
        adaptive.ack(k, mss);
    }
    if (k.cwnd > k.remote_window) {
        k.cwnd = k.remote_window;
        k.increment = @as(u64, k.remote_window) * mss;
    }
}
fn markFastAck(k: anytype, sequence: u32, timestamp: u32) void {
    if (wire.diff(sequence, k.send_una) >= 0 and wire.diff(sequence, k.send_next) < 0) {
        for (k.send_buffer.items) |*s| {
            if (wire.diff(sequence, s.sequence) < 0) break;
            if (sequence != s.sequence and wire.diff(timestamp, s.timestamp) >= 0) s.fast_acks +|= 1;
        }
    }
}

inline fn advanceAck(k: anytype, header: wire.Header, before: u32, progress: acknowledgments.Progress) u32 {
    if (progress.signal) markFastAck(k, header.sequence, header.timestamp);
    if (wire.diff(k.send_una, before) <= 0) return 0;
    grow(k, progress.sample);
    return 1;
}

inline fn applyCompactAck(k: anytype, header: wire.Header, sent_end: u32) u32 {
    const before = k.send_una;
    k.remote_window = header.window;
    const progress = acknowledgments.apply(k, header, sent_end);
    return advanceAck(k, header, before, progress);
}

pub fn inputCompactAcks(k: anytype, batch: compact.Batch) !u32 {
    const sent_end = acknowledgments.transmittedEnd(k);
    const first = batch.header(0, k.conv);
    if (wire.diff(first.unacknowledged, sent_end) > 0) return error.InvalidAcknowledgment;
    for (1..batch.count()) |index| {
        if (wire.diff(batch.sequence(index) +% 1, sent_end) > 0) return error.InvalidAcknowledgment;
    }
    // Retire ACKs only after checking every cursor in the record.
    var events = applyCompactAck(k, first, sent_end);
    for (1..batch.count()) |index| events += applyCompactAck(k, batch.header(index, k.conv), sent_end);
    return events;
}

/// Returns the number of cumulative progress events acknowledged by this
/// datagram. ACK-only batches count each ACK segment that advances the
/// cumulative prefix so batched ACKs preserve per-ACK RTT, congestion and FEC
/// qualification behavior; mixed datagrams retain one event per datagram.
pub fn input(k: anytype, packet: []const u8) !u32 {
    // Validate the complete datagram before changing state; malformed suffixes
    // must not acknowledge or deliver a valid-looking prefix.
    if (packet.len < wire.overhead) return error.TruncatedPacket;
    var offset: usize = 0;
    var ack_count: usize = 0;
    var non_ack = false;
    const sent_end = acknowledgments.transmittedEnd(k);
    while (offset < packet.len) {
        const h = try wire.Header.decode(packet[offset..]);
        if (h.conv != k.conv) return error.ConversationMismatch;
        if (wire.diff(h.unacknowledged, sent_end) > 0) return error.InvalidAcknowledgment;
        if (h.length > packet.len - offset - wire.overhead or
            (h.command != .push and (h.length != 0 or h.fragment != 0)) or
            (h.command == .push and h.fragment >= 128)) return error.InvalidLength;
        if (h.command == .push) ack_count += 1;
        if (h.command != .ack) non_ack = true;
        offset += wire.overhead + h.length;
    }
    if (ack_count > k.config.max_pending_acks -| k.acks.items.len) return error.AckQueueFull;
    try k.acks.ensureUnusedCapacity(k.allocator, ack_count);
    const only_acks = !non_ack;
    const previous_una = k.send_una;
    var max_ack: ?u32 = null;
    var latest_timestamp: u32 = 0;
    var latest_sample: ?recovery.Sample = null;
    var events: u32 = 0;
    offset = 0;
    while (offset < packet.len) {
        const h = try wire.Header.decode(packet[offset..]);
        const data = packet[offset + wire.overhead ..][0..h.length];
        const before_segment = k.send_una;
        k.remote_window = h.window;
        const progress = acknowledgments.apply(k, h, sent_end);
        switch (h.command) {
            .ack => {
                if (only_acks) {
                    events += advanceAck(k, h, before_segment, progress);
                } else {
                    if (progress.sample) |sample| latest_sample = sample;
                    if (progress.signal and (max_ack == null or
                        (wire.diff(h.sequence, max_ack.?) > 0 and wire.diff(h.timestamp, latest_timestamp) > 0)))
                    {
                        max_ack = h.sequence;
                        latest_timestamp = h.timestamp;
                    }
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
                    // Promote before recording the ACK so an allocation failure
                    // cannot acknowledge data that remains stuck in the buffer.
                    try state.promote(k);
                    k.acks.appendAssumeCapacity(.{ .sequence = h.sequence, .timestamp = h.timestamp, .unacknowledged = k.receive_next });
                }
            },
            .window_ask => k.probe |= 2,
            .window_tell => {},
        }
        offset += wire.overhead + h.length;
    }
    if (!only_acks) {
        if (max_ack) |sn| markFastAck(k, sn, latest_timestamp);
        if (wire.diff(k.send_una, previous_una) > 0) {
            events = 1;
            grow(k, latest_sample);
        }
    }
    return events;
}
