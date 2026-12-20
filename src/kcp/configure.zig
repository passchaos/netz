//! Validated runtime configuration preserves already queued/in-flight data.
const state = @import("state.zig");
const wire = @import("wire.zig");
const ack = @import("ack.zig");
const packet_storage = @import("packet_storage.zig");

fn mtuRange(value: u32) !void {
    if (value < 50 or value > 65507) return error.InvalidConfig;
}
fn mtuSegments(k: anytype, value: u32) !void {
    // Refragmenting an already transmitted message would change its framing.
    // Reject incompatible shrink, while allowing safe increases and small data.
    for (k.send_queue.items) |s| if (s.data.len > value - wire.overhead) return error.MtuBusy;
    for (k.send_buffer.items) |s| if (s.data.len > value - wire.overhead) return error.MtuBusy;
}
fn applyMtu(k: anytype, value: u32) void {
    k.config.mtu = value;
    k.increment = @as(u64, k.cwnd) * k.mss();
}
pub fn mtu(k: anytype, value: u32) !void {
    try mtuRange(value);
    if (value == k.config.mtu) return;
    try mtuSegments(k, value);
    const allocation = try k.allocator.alloc(u8, value + packet_storage.trailer_size);
    const replacement = allocation[0..value];
    @memcpy(packet_storage.trailer(replacement), packet_storage.trailer(k.packet_buffer));
    k.allocator.free(k.packet_buffer.ptr[0 .. k.packet_buffer.len + packet_storage.trailer_size]);
    k.packet_buffer = replacement;
    applyMtu(k, value);
}
pub fn mtuWithinCapacity(k: anytype, value: u32) !void {
    try mtuRange(value);
    if (value == k.config.mtu) return;
    try mtuSegments(k, value);
    if (value > k.packet_buffer.len) return error.MtuCapacityExceeded;
    applyMtu(k, value);
}
pub fn windows(k: anytype, send: u16, receive: u16) !void {
    if (send == 0 or receive < 128) return error.InvalidConfig;
    if (k.config.receive_window != receive) k.probe |= 2;
    k.config.send_window = send;
    k.config.receive_window = receive;
}
pub fn timing(k: anytype, nodelay: u2, interval: u32, fast_resend: u32, congestion: bool) !void {
    if (interval < 10 or interval > 5000) return error.InvalidConfig;
    k.config.nodelay = nodelay;
    k.config.interval_ms = interval;
    k.config.fast_resend = fast_resend;
    k.config.congestion_control = congestion;
    state.recomputeRto(k);
    if (k.updated) k.flush_at = k.current;
}
pub fn minimumRto(k: anytype, value: u32) !void {
    if (value == 0 or value > 60000) return error.InvalidConfig;
    k.config.minimum_rto_ms = value;
    state.recomputeRto(k);
}
pub fn ackPolicy(k: anytype, threshold: u16, delay: u32, on_reorder: bool) !void {
    if (delay > 5000 or threshold > k.config.max_pending_acks) return error.InvalidConfig;
    k.config.ack_flush_threshold = threshold;
    k.config.ack_max_delay_ms = delay;
    k.config.ack_on_reorder = on_reorder;
    k.ack_due_at = null;
    ack.schedule(k);
}
pub fn streamMode(k: anytype, enabled: bool) !void {
    if (enabled == k.config.stream) return;
    if (k.pendingSend() != 0 or k.receive_queue.items.len != 0 or k.receive_buffer.items.len != 0) return error.StreamModeBusy;
    k.config.stream = enabled;
}
