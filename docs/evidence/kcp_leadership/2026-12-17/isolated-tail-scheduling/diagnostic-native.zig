//! Concurrent byte-verified echo scaling over shared or independent endpoints.
const std = @import("std");
const netz = @import("netz");
const runtime = netz.kcp.runtime;
const Future = std.Io.Future(anyerror!void);
const psk = [_]u8{0x42} ** 32;
const protection = @import("kcp_fec_policy");
const State = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    count: usize,
    iterations: usize,
    payload: usize,
    options: runtime.Options,
    samples: []u64,
    sums: []u64,
    diag_client: ?[]u64 = null,
    diag_server: ?[]u64 = null,
    mutex: std.Io.Mutex = .init,
    ready: usize = 0,
    complete: usize = 0,
    sent_bytes: u64 = 0,
    received_bytes: u64 = 0,
    ready_event: std.Io.Event = .unset,
    start_event: std.Io.Event = .unset,
    done_event: std.Io.Event = .unset,
    fn mark(self: *State, done: bool) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const counter = if (done) &self.complete else &self.ready;
        counter.* += 1;
        if (counter.* == self.count) (if (done) &self.done_event else &self.ready_event).set(self.io);
    }
    fn wait(self: *State, event: *std.Io.Event, seconds: i64) !void {
        const deadline = std.Io.Clock.Timestamp.fromNow(self.io, .{ .clock = .awake, .raw = .fromSeconds(seconds) });
        while (true) {
            event.waitTimeout(self.io, .{ .deadline = deadline }) catch |err| switch (err) {
                error.Timeout => {
                    if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.raw.nanoseconds) return err;
                    continue;
                },
                else => return err,
            };
            return;
        }
    }
};
fn now(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
fn read(conn: *runtime.Connection, out: []u8) !void {
    var used: usize = 0;
    while (used < out.len) {
        const n = try conn.readWithTimeout(out[used..], .fromSeconds(30));
        if (n == 0) return error.EarlyEof;
        used += n;
    }
}
fn write(conn: *runtime.Connection, bytes: []const u8) !void {
    var committed: usize = 0;
    try conn.writeWithDeadline(bytes, &committed, .fromNow(conn.owner.io, .{ .clock = .awake, .raw = .fromSeconds(30) }));
}
fn fill(bytes: []u8, id: usize, sequence: usize) void {
    for (bytes, 0..) |*byte, index| byte.* = @truncate(index * 17 + id * 13 + 3);
    std.mem.writeInt(u64, bytes[0..8], sequence, .little);
}
fn client(state: *State, shared: ?*runtime.Endpoint, address: std.Io.net.IpAddress, id: usize) anyerror!void {
    var local_options = state.options;
    local_options.max_connections = 1;
    local_options.max_pending = 1;
    local_options.max_draining = 1;
    var owned: ?runtime.Endpoint = if (shared == null) try runtime.Endpoint.bind(state.allocator, state.io, .{ .ip4 = .loopback(0) }, local_options) else null;
    defer if (owned) |*endpoint| endpoint.deinit();
    const endpoint = shared orelse &owned.?;
    var conn = try endpoint.connectWithTimeout(address, .fromSeconds(30));
    defer conn.abort();
    if ((conn.maxDatagramSize() > 0) != state.options.parameters.datagrams) return error.DatagramCapabilityMismatch;
    try protection.verify(&conn, state.options.parameters.fec_data > 0, state.options.fec_policy);
    if (comptime @hasField(runtime.Options, "notification_policy")) {
        if (conn.owner.options.notification_policy != state.options.notification_policy) return error.NotificationPolicyMismatch;
    }
    var ready: [16]u8 = undefined;
    std.mem.writeInt(u32, ready[0..4], @intCast(id), .little);
    std.mem.writeInt(u32, ready[4..8], @intCast(state.iterations), .little);
    std.mem.writeInt(u32, ready[8..12], @intCast(state.payload), .little);
    std.mem.writeInt(u32, ready[12..16], 0x4b435053, .little);
    try write(&conn, &ready);
    var acknowledged: [16]u8 = undefined;
    try read(&conn, &acknowledged);
    if (!std.mem.eql(u8, &ready, &acknowledged)) return error.ReadyMismatch;
    state.mark(false);
    try state.wait(&state.start_event, 30);
    const bytes = try state.allocator.alloc(u8, state.payload);
    defer state.allocator.free(bytes);
    const out = try state.allocator.alloc(u8, state.payload);
    defer state.allocator.free(out);
    try write(&conn, &.{0x56});
    for (0..state.iterations) |sequence| {
        fill(bytes, id, sequence);
        const started = now(state.io);
        try write(&conn, bytes);
        const wrote = now(state.io);
        try read(&conn, out);
        const finished = now(state.io);
        if (!std.mem.eql(u8, bytes, out)) return error.PayloadMismatch;
        const index = id * state.iterations + sequence;
        state.samples[index] = finished - started;
        if (state.diag_client) |diag| {
            diag[index * 3] = started;
            diag[index * 3 + 1] = wrote;
            diag[index * 3 + 2] = finished;
        }
        for (out) |byte| state.sums[id] += byte;
    }
    try write(&conn, &.{0x7f});
    var receipt: [16]u8 = undefined;
    try read(&conn, &receipt);
    if (std.mem.readInt(u64, receipt[0..8], .little) != state.iterations * state.payload or std.mem.readInt(u64, receipt[8..16], .little) != state.sums[id]) return error.ReceiptMismatch;
    state.mark(true);
    try write(&conn, &.{0x6f});
    try conn.closeWithTimeout(.fromSeconds(30));
    if (owned) |endpoint_value| {
        const traffic = endpoint_value.stats();
        state.mutex.lockUncancelable(state.io);
        state.sent_bytes += traffic.sent_bytes;
        state.received_bytes += traffic.received_bytes;
        state.mutex.unlock(state.io);
    }
    try std.Io.sleep(state.io, .fromMilliseconds(500), .awake);
}
fn server(state: *State, value: runtime.Connection) anyerror!void {
    var conn = value;
    defer conn.abort();
    if ((conn.maxDatagramSize() > 0) != state.options.parameters.datagrams) return error.DatagramCapabilityMismatch;
    try protection.verify(&conn, state.options.parameters.fec_data > 0, state.options.fec_policy);
    if (comptime @hasField(runtime.Options, "notification_policy")) {
        if (conn.owner.options.notification_policy != state.options.notification_policy) return error.NotificationPolicyMismatch;
    }
    var ready: [16]u8 = undefined;
    try read(&conn, &ready);
    const id = std.mem.readInt(u32, ready[0..4], .little);
    if (id >= state.count or std.mem.readInt(u32, ready[4..8], .little) != state.iterations or std.mem.readInt(u32, ready[8..12], .little) != state.payload or std.mem.readInt(u32, ready[12..16], .little) != 0x4b435053) return error.InvalidReady;
    try write(&conn, &ready);
    var go: [1]u8 = undefined;
    try read(&conn, &go);
    if (go[0] != 0x56) return error.InvalidGo;
    const bytes = try state.allocator.alloc(u8, state.payload);
    defer state.allocator.free(bytes);
    const expected = try state.allocator.alloc(u8, state.payload);
    defer state.allocator.free(expected);
    for (0..state.iterations) |sequence| {
        fill(expected, id, sequence);
        try read(&conn, bytes);
        const received = now(state.io);
        if (!std.mem.eql(u8, expected, bytes)) return error.PayloadMismatch;
        for (bytes) |byte| state.sums[id] += byte;
        try write(&conn, bytes);
        const sent = now(state.io);
        if (state.diag_server) |diag| {
            const index = id * state.iterations + sequence;
            diag[index * 2] = received;
            diag[index * 2 + 1] = sent;
        }
    }
    try read(&conn, &go);
    if (go[0] != 0x7f) return error.InvalidDone;
    var receipt: [16]u8 = undefined;
    std.mem.writeInt(u64, receipt[0..8], state.iterations * state.payload, .little);
    std.mem.writeInt(u64, receipt[8..16], state.sums[id], .little);
    try write(&conn, &receipt);
    try read(&conn, &go);
    if (go[0] != 0x6f) return error.InvalidReceiptAck;
    try conn.closeWithTimeout(.fromSeconds(30));
    try std.Io.sleep(state.io, .fromMilliseconds(500), .awake);
}
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 9) return error.InvalidArgument;
    const is_server = std.mem.eql(u8, args[1], "server");
    if (!is_server and !std.mem.eql(u8, args[1], "client")) return error.InvalidArgument;
    const port = try std.fmt.parseInt(u16, args[2], 10);
    const count = try std.fmt.parseInt(usize, args[3], 10);
    const iterations = try std.fmt.parseInt(usize, args[4], 10);
    const payload = try std.fmt.parseInt(usize, args[5], 10);
    const fec = try std.fmt.parseInt(u1, args[6], 10);
    const shared = try std.fmt.parseInt(u1, args[7], 10);
    const executors = try std.fmt.parseInt(u8, args[8], 10);
    if (count == 0 or count > 1024 or iterations == 0 or iterations > 10000 or payload < 8 or payload > 32768 or executors == 0 or executors > 16) return error.InvalidArgument;
    const allocator = std.heap.c_allocator;
    var backend = try netz.runtime.Backend.initWithExecutors(allocator, executors);
    defer backend.deinit();
    const io = backend.io();
    const configured_policy = try protection.read(init.environ_map);
    const per_connection = @import("kcp_notification_options").per_connection;
    const datagrams = if (init.environ_map.get("NETZ_KCP_DATAGRAM_CAPABILITY")) |value| try std.fmt.parseInt(u1, value, 10) != 0 else false;
    var options: runtime.Options = .{ .psk = psk, .parameters = .{ .datagrams = datagrams, .ack_threshold = 1, .ack_delay_ms = 0, .fec_data = if (fec == 1) 10 else 0, .fec_parity = if (fec == 1) 3 else 0 }, .fec_policy = if (fec == 1) configured_policy orelse .{} else .{}, .max_connections = count, .max_pending = count, .max_draining = count, .congestion_control = true };
    if (comptime @hasField(runtime.Options, "notification_policy")) options.notification_policy = if (per_connection) .per_connection else .broadcast else if (per_connection) return error.UnsupportedNotificationPolicy;
    std.debug.print("{{\"notification_policy\":\"{s}\"}}\n", .{if (per_connection) "per_connection" else "broadcast"});
    var state: State = .{ .allocator = allocator, .io = io, .count = count, .iterations = iterations, .payload = payload, .options = options, .samples = try allocator.alloc(u64, count * iterations), .sums = try allocator.alloc(u64, count) };
    defer allocator.free(state.samples);
    defer allocator.free(state.sums);
    @memset(state.samples, 0);
    @memset(state.sums, 0);
    const diag_path = init.environ_map.get("NETZ_KCP_DIAG_PATH");
    const diag_client: ?[]u64 = if (diag_path != null and !is_server) try allocator.alloc(u64, count * iterations * 3) else null;
    const diag_server: ?[]u64 = if (diag_path != null and is_server) try allocator.alloc(u64, count * iterations * 2) else null;
    state.diag_client = diag_client;
    state.diag_server = diag_server;
    defer if (diag_client) |d| allocator.free(d);
    defer if (diag_server) |d| allocator.free(d);
    var endpoint: ?runtime.Endpoint = if (is_server or shared == 1) try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(if (is_server) port else 0) }, state.options) else null;
    defer if (endpoint) |*owner| owner.deinit();
    const futures = try allocator.alloc(Future, count);
    defer allocator.free(futures);
    var used: usize = 0;
    defer for (futures[0..used]) |*future| future.cancel(io) catch {};
    var elapsed: u64 = 0;
    if (is_server) {
        while (used < count) : (used += 1) {
            var conn = try endpoint.?.acceptWithTimeout(.fromSeconds(30));
            futures[used] = std.Io.concurrent(io, server, .{ &state, conn }) catch |err| {
                conn.abort();
                return err;
            };
        }
    } else {
        while (used < count) : (used += 1) futures[used] = try std.Io.concurrent(io, client, .{ &state, if (shared == 1) &endpoint.? else null, std.Io.net.IpAddress{ .ip4 = .loopback(port) }, used });
        try state.wait(&state.ready_event, 30);
        const started = now(io);
        state.start_event.set(io);
        try state.wait(&state.done_event, 120);
        elapsed = now(io) - started;
    }
    for (futures) |*future| try future.await(io);
    std.debug.print("{{\"datagram_capability\":{s}}}\n", .{if (state.options.parameters.datagrams) "true" else "false"});
    protection.report(state.options.fec_policy, fec == 1, count);
    std.mem.sort(u64, state.samples, {}, std.sort.asc(u64));
    var checksum: u64 = 0;
    for (state.sums) |sum| checksum += sum;
    const stats = if (endpoint) |owner| owner.stats() else runtime.Stats{ .sent_bytes = state.sent_bytes, .received_bytes = state.received_bytes };
    std.debug.print("{{\"udp_batches\":{{\"sent\":{d},\"received\":{d},\"max_received\":{d}}}}}\n", .{ stats.sent_batches, stats.received_batches, stats.max_received_batch });
    std.debug.print("{{\"protocol\":\"{s}\",\"role\":\"{s}\",\"connections\":{d},\"iterations\":{d},\"payload_bytes\":{d},\"total_bytes\":{d},\"checksum\":{d},\"elapsed_ns\":{d},\"p50_ns\":{d},\"p99_ns\":{d},\"sent_bytes\":{d},\"received_bytes\":{d}}}\n", .{ if (shared == 1) "native_shared" else "native_isolated", if (is_server) "server" else "client", count, iterations, payload, count * iterations * payload, checksum, elapsed, if (is_server) 0 else state.samples[(state.samples.len - 1) / 2], if (is_server) 0 else state.samples[(state.samples.len * 99 + 99) / 100 - 1], if (!is_server and shared == 0) state.sent_bytes else stats.sent_bytes, if (!is_server and shared == 0) state.received_bytes else stats.received_bytes });
    if (diag_path) |path| {
        runtime.diagnostics.diagPrint();
        if (diag_client) |d| try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = std.mem.sliceAsBytes(d) });
        if (diag_server) |d| try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = std.mem.sliceAsBytes(d) });
    }
}
