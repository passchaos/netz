//! Minimal zio UDP ping-pong client/server for isolated scheduling diagnostics.
const std = @import("std");
const zio = @import("zio");
const Io = std.Io;

fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

const Outcome = struct {
    message: ?Io.net.IncomingMessage = null,
    failure: ?anyerror = null,
};

fn receiveTimed(socket: *Io.net.Socket, io: Io, buffer: []u8, timeout: Io.Timeout) Outcome {
    const message = socket.receiveTimeout(io, buffer, timeout) catch |err| return .{ .failure = err };
    return .{ .message = message };
}

fn waitTask(socket: *Io.net.Socket, io: Io, buffer: []u8, deadline: Io.Clock.Timestamp, done: *std.atomic.Value(bool), event: *Io.Event) Outcome {
    const outcome = receiveTimed(socket, io, buffer, .{ .deadline = deadline });
    done.store(true, .release);
    event.set(io);
    return outcome;
}

const State = struct {
    io: Io,
    count: usize,
    iterations: usize,
    payload: usize,
    helper: bool,
    server: Io.net.IpAddress,
    samples: []u64,
    ready: std.atomic.Value(usize) = .init(0),
    done: std.atomic.Value(usize) = .init(0),
    start: Io.Event = .unset,
    done_event: Io.Event = .unset,
};

fn clientTask(state: *State, id: usize) anyerror!void {
    const io = state.io;
    var socket = try Io.net.IpAddress.bind(&.{ .ip4 = .loopback(0) }, io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);
    var send_buf: [1024]u8 = undefined;
    var recv_buf: [1024]u8 = undefined;
    _ = state.ready.fetchAdd(1, .release);
    try state.start.wait(io);
    for (0..state.iterations) |seq| {
        for (&send_buf, 0..) |*b, i| b.* = @truncate(i * 17 + id * 13 + 3);
        std.mem.writeInt(u64, send_buf[0..8], seq, .little);
        const started = now(io);
        try socket.send(io, &state.server, send_buf[0..state.payload]);
        const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(30) });
        if (state.helper) {
            var done = std.atomic.Value(bool).init(false);
            var event: Io.Event = .unset;
            var future = try Io.concurrent(io, waitTask, .{ &socket, io, recv_buf[0..state.payload], deadline, &done, &event });
            try event.wait(io);
            const outcome = if (done.load(.acquire)) future.await(io) else future.cancel(io);
            event.reset();
            const message = outcome.message orelse return outcome.failure orelse error.Missing;
            _ = message;
        } else {
            const outcome = receiveTimed(&socket, io, recv_buf[0..state.payload], .{ .deadline = deadline });
            if (outcome.failure) |err| return err;
            if (outcome.message == null) return error.Missing;
        }
        if (!std.mem.eql(u8, send_buf[0..state.payload], recv_buf[0..state.payload])) return error.PayloadMismatch;
        state.samples[id * state.iterations + seq] = now(io) - started;
    }
    if (state.done.fetchAdd(1, .release) + 1 == state.count) state.done_event.set(io);
}

fn pct(values: []u64, p: usize) u64 {
    std.mem.sort(u64, values, {}, std.sort.asc(u64));
    const index = @min(values.len - 1, (values.len * p + 99) / 100 - 1);
    return values[index];
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 6) return error.InvalidArgument;
    const is_server = std.mem.eql(u8, args[1], "server");
    const port = try std.fmt.parseInt(u16, args[2], 10);
    const count = try std.fmt.parseInt(usize, args[3], 10);
    const iterations = try std.fmt.parseInt(usize, args[4], 10);
    const payload = try std.fmt.parseInt(usize, args[5], 10);
    const helper = args.len > 6 and std.mem.eql(u8, args[6], "helper");
    const allocator = std.heap.c_allocator;
    var runtime = try zio.Runtime.init(allocator, .{ .executors = .exact(1) });
    defer runtime.deinit();
    const io = runtime.io();
    if (is_server) {
        var socket = try Io.net.IpAddress.bind(&.{ .ip4 = .loopback(port) }, io, .{ .mode = .dgram, .protocol = .udp });
        defer socket.close(io);
        var buffer: [2048]u8 = undefined;
        while (true) {
            const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(60) });
            const message = socket.receiveTimeout(io, &buffer, .{ .deadline = deadline }) catch |err| switch (err) {
                error.Timeout => continue,
                else => return err,
            };
            try socket.send(io, &message.from, message.data);
        }
    }
    const server_addr: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const samples = try allocator.alloc(u64, count * iterations);
    defer allocator.free(samples);
    @memset(samples, 0);
    var state: State = .{ .io = io, .count = count, .iterations = iterations, .payload = payload, .helper = helper, .server = server_addr, .samples = samples };
    const futures = try allocator.alloc(Io.Future(anyerror!void), count);
    defer allocator.free(futures);
    for (futures, 0..) |*future, i| future.* = try Io.concurrent(io, clientTask, .{ &state, i });
    while (state.ready.load(.acquire) < count) try Io.sleep(io, .fromMilliseconds(1), .awake);
    const started = now(io);
    state.start.set(io);
    try state.done_event.wait(io);
    const elapsed = now(io) - started;
    for (futures) |*future| try future.await(io);
    const p50 = pct(samples, 50);
    const p99 = pct(samples, 99);
    std.debug.print("{{\"helper\":{s},\"elapsed_ns\":{d},\"p50_ns\":{d},\"p99_ns\":{d}}}\n", .{ if (helper) "true" else "false", elapsed, p50, p99 });
}
