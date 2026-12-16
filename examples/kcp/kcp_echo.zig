//! Authenticated native UDP echo with real cookie/X25519 negotiation and FEC.
const std = @import("std");
const netz = @import("netz");
fn echo(listener: *netz.kcp.runtime.Endpoint) !void {
    var connection = try listener.acceptWithTimeout(.fromSeconds(5));
    defer connection.abort();
    var data: [256]u8 = undefined;
    const n = try connection.readWithTimeout(&data, .fromSeconds(5));
    _ = try connection.sendWithTimeout(data[0..n], .fromSeconds(5));
    const until = std.Io.Clock.Timestamp.fromNow(listener.impl.io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    while (true) {
        if (try listener.poll(until)) |event| {
            switch (event) {
                .closed => return,
                else => {},
            }
        }
    }
}
pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    // Shared example key; applications provision their own peer credentials.
    const options = netz.kcp.runtime.Options{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .fec_data = 3, .fec_parity = 2 }, .fec_policy = .{ .max_group_age_ms = 10, .max_retained_age_ms = 200 } };
    var listener = try netz.kcp.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try netz.kcp.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var task = try std.Io.concurrent(io, echo, .{&listener});
    defer task.cancel(io) catch {};
    var connection = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer connection.abort();
    if (!std.meta.eql(options.fec_policy, try connection.fecPolicy())) return error.FecPolicyMismatch;
    const message = "hello over authenticated KCP";
    _ = try connection.sendWithTimeout(message, .fromSeconds(5));
    var output: [message.len]u8 = undefined;
    var offset: usize = 0;
    while (offset < output.len) {
        const n = try connection.readWithTimeout(output[offset..], .fromSeconds(5));
        if (n == 0) return error.EarlyEof;
        offset += n;
    }
    if (!std.mem.eql(u8, message, &output)) return error.PayloadMismatch;
    try connection.closeWithTimeout(.fromSeconds(5));
    try task.await(io);
    std.debug.print("Authenticated KCP + FEC echo verified: {s}\n", .{output});
}
