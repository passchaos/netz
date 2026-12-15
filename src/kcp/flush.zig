//! MTU packet packing, window probes and timeout/fast retransmission.
const std = @import("std");
const wire = @import("wire.zig");
const state = @import("state.zig");
const Writer = struct {
    used: usize = 0,
    fn emit(self: *Writer, k: anytype) !void {
        if (self.used == 0) return;
        try k.output.send(k.output.context, k.packet_buffer[0..self.used]);
        k.stats.datagrams_sent += 1;
        k.stats.bytes_sent += self.used;
        self.used = 0;
    }
    fn append(self: *Writer, k: anytype, header: wire.Header, data: []const u8) !void {
        if (self.used + wire.overhead + data.len > k.config.mtu) try self.emit(k);
        header.encode(k.packet_buffer[self.used..][0..wire.overhead]);
        self.used += wire.overhead;
        @memcpy(k.packet_buffer[self.used..][0..data.len], data);
        self.used += data.len;
    }
};

pub fn flush(k: anytype) !void {
    if (!k.updated) return;
    var writer: Writer = .{};
    var h: wire.Header = .{ .conv = k.conv, .command = .ack, .window = k.unusedWindow(), .unacknowledged = k.receive_next };
    for (k.acks.items) |ack| {
        h.sequence = ack.sequence;
        h.timestamp = ack.timestamp;
        try writer.append(k, h, &.{});
    }
    // Retain ACKs until the whole flush succeeds; retry may duplicate ACKs.
    h.sequence = 0;
    h.timestamp = 0;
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
    for (k.send_buffer.items) |*s| {
        var send = false;
        if (s.transmissions == 0) {
            send = true;
            s.transmissions = 1;
            s.rto = k.rx_rto;
            s.resend_at = k.current +% s.rto +% (if (k.config.nodelay == 0) k.rx_rto / 8 else @as(u32, 0));
        } else if (wire.diff(k.current, s.resend_at) >= 0) {
            send = true;
            s.transmissions +|= 1;
            k.stats.timeout_retransmits += 1;
            s.rto +|= if (k.config.nodelay == 0) @max(s.rto, k.rx_rto) else (if (k.config.nodelay == 1) s.rto else k.rx_rto) / 2;
            // Keep serial-number deadlines in the unambiguous half range.
            s.rto = @min(s.rto, 0x7fffffff);
            s.resend_at = k.current +% s.rto;
            lost = true;
        } else if (k.config.fast_resend > 0 and s.fast_acks >= k.config.fast_resend and
            (k.config.fast_limit == 0 or s.transmissions <= k.config.fast_limit))
        {
            send = true;
            s.transmissions +|= 1;
            s.fast_acks = 0;
            s.resend_at = k.current +% s.rto;
            k.stats.fast_retransmits += 1;
            changed = true;
        }
        if (!send) continue;
        s.timestamp = k.current;
        h.command = .push;
        h.fragment = s.fragment;
        h.sequence = s.sequence;
        h.timestamp = s.timestamp;
        h.length = @intCast(s.data.len);
        try writer.append(k, h, s.data);
        k.stats.segments_sent += 1;
        if (s.transmissions >= k.config.dead_link) k.dead = true;
    }
    try writer.emit(k);
    k.acks.clearRetainingCapacity();
    k.probe = 0;
    if (changed) {
        k.ssthresh = @max(2, (k.send_next -% k.send_una) / 2);
        k.cwnd = k.ssthresh +| k.config.fast_resend;
        k.increment = @as(u64, k.cwnd) * k.mss();
    }
    if (lost) {
        k.ssthresh = @max(2, prior_cwnd / 2);
        k.cwnd = 1;
        k.increment = k.mss();
    }
    if (k.cwnd < 1) {
        k.cwnd = 1;
        k.increment = k.mss();
    }
}
