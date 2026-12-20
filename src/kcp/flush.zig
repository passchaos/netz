//! MTU packet packing, window probes and timeout/fast retransmission.
const std = @import("std");
const wire = @import("wire.zig");
const state = @import("state.zig");
const Writer = @import("output.zig").Writer;
const transmission = @import("flush/transmission.zig");
const loss = @import("flush/loss.zig");
const ack = @import("ack.zig");
const adaptive = @import("congestion/adaptive.zig");
const TimeoutProbe = @import("congestion/recovery.zig").TimeoutProbe;

pub fn flush(k: anytype) !void {
    if (!k.updated) return;
    var writer: Writer = .{};
    var h: wire.Header = .{ .conv = k.conv, .command = .ack, .window = k.unusedWindow(), .unacknowledged = k.receive_next };
    // Retain ACKs until the whole flush succeeds; retry may duplicate ACKs.
    try ack.appendPending(k, &writer, h);
    if (k.remote_window == 0) {
        if (k.probe_wait == 0) {
            k.probe_wait = 5000;
            k.probe_at = k.current +% k.probe_wait;
        } else if (wire.diff(k.current, k.probe_at) >= 0) {
            k.probe_wait = @min(120000, @max(5000, k.probe_wait) + k.probe_wait / 2);
            k.probe_at = k.current +% k.probe_wait;
            k.probe |= 1;
        }
    } else {
        k.probe_wait = 0;
        k.probe_at = 0;
    }
    if (k.probe & 1 != 0) {
        h.command = .window_ask;
        try writer.append(k, h, &.{});
    }
    if (k.probe & 2 != 0) {
        h.command = .window_tell;
        try writer.append(k, h, &.{});
    }
    // Pacing applies to reliable data, while ACKs/window control remain prompt.
    if (k.output.pacing != null) try writer.emit(k);
    const prior_cwnd = k.cwnd;
    var window: u32 = @min(k.config.send_window, k.remote_window);
    if (k.config.congestion_control) window = @min(window, k.cwnd);
    var move: usize = 0;
    while (move < k.send_queue.items.len and wire.diff(k.send_next +% @as(u32, @intCast(move)), k.send_una +% window) < 0) : (move += 1) {}
    try k.send_buffer.ensureUnusedCapacity(k.allocator, move);
    for (k.send_queue.items[0..move]) |s| {
        var segment = s;
        segment.sequence = k.send_next;
        segment.resend_at = k.current;
        segment.rto = k.rx_rto;
        k.send_next +%= 1;
        k.send_buffer.appendAssumeCapacity(segment);
    }
    state.removePrefix(&k.send_queue, move);
    var changed = false;
    var lost = false;
    var timeout_probe: ?TimeoutProbe = null;
    var retry_spacing = adaptive.timeoutSpacing(k, k.current);
    if (k.send_buffer.items.len > 0) {
        var packet_data = false;
        const allow_early = move == 0;
        const snapshot = loss.Snapshot.init(k);
        for (k.send_buffer.items) |*s| {
            if (!transmission.neededWithSnapshot(snapshot, s, allow_early)) continue;
            if (retry_spacing) |wait| {
                const deadline = snapshot.timeout(s);
                const spaced = wait.deadline(s, deadline);
                if (spaced != deadline and wire.diff(spaced, k.current) > 0) continue;
            }
            if (k.output.pacing) |pacing| {
                if (writer.used + wire.overhead + s.data.len > k.config.mtu) {
                    try writer.emit(k);
                    packet_data = false;
                }
                if (!packet_data and !pacing.allow(k.output.context, k.config.mtu, k.current)) break;
            }
            var attempt = transmission.prepareWithSnapshot(k, s, allow_early, snapshot);
            if (k.output.pacing) |pacing| {
                const at = pacing.earliest(k.output.context, k.current);
                const delay = wire.diff(at, k.current);
                if (delay > 0) {
                    attempt.timestamp = at;
                    attempt.resend_at +%= @intCast(delay);
                }
            }
            h.command = .push;
            h.fragment = s.fragment;
            h.sequence = s.sequence;
            h.timestamp = attempt.timestamp;
            h.length = @intCast(s.data.len);
            try writer.append(k, h, s.data);
            packet_data = true;
            switch (attempt.reason) {
                .initial => {},
                .timeout => {
                    if (!lost and k.config.early_retransmit and k.config.congestion_control and
                        s.transmissions == 1 and wire.diff(attempt.timestamp, s.timestamp) > 0)
                    {
                        timeout_probe = .{ .sequence = s.sequence, .first_sent_at = s.timestamp };
                        if (!changed and s.fast_acks == 0)
                            retry_spacing = adaptive.startTimeoutSpacing(k, timeout_probe.?, @import("receive/ack.zig").transmittedEnd(k)) orelse retry_spacing;
                    }
                    k.stats.timeout_retransmits += 1;
                    lost = true;
                },
                .fast, .early => {
                    k.stats.fast_retransmits += 1;
                    changed = true;
                },
            }
            attempt.commit(s);
            k.stats.segments_sent += 1;
            if (s.transmissions >= k.config.dead_link) k.dead = true;
        }
    }
    try writer.emit(k);
    ack.reset(k);
    k.probe = 0;
    if (changed and !lost and adaptive.canFastRecover(k)) {
        k.ssthresh = @max(2, (k.send_next -% k.send_una) / 2);
        k.cwnd = k.ssthresh +| k.config.fast_resend;
        k.increment = @as(u64, k.cwnd) * k.mss();
    }
    if (lost) {
        adaptive.onTimeout(k, prior_cwnd, @import("receive/ack.zig").transmittedEnd(k), timeout_probe, retry_spacing);
    }
    if (k.cwnd < 1) {
        k.cwnd = 1;
        k.increment = k.mss();
    }
}
