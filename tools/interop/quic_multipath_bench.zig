//! RFC 10069 multipath loopback benchmark.
//!
//! Runs a raw 1-RTT client/server pair over loopback (no TLS) and compares a
//! single-path bulk STREAM transfer against the same transfer split across
//! path 0 and a CID-routed path 1. Rounds alternate the mode order so the
//! comparison stays interleaved, and the tool prints per-run MiB/s. `--batch`
//! groups packets through `sendManyProgressOnPath` so the comparison is not
//! limited by per-packet call overhead.

const std = @import("std");
const netz = @import("netz");
const quic = netz.quic;
const one_rtt = quic.one_rtt;
const net = std.Io.net;

const Mode = enum { single, dual };

fn bindBenchEndpoint(
    allocator: std.mem.Allocator,
    io: std.Io,
    address_text: ?[]const u8,
) !quic.runtime.Endpoint {
    const address: net.Ip4Address = if (address_text) |text|
        net.Ip4Address.parse(text, 0) catch return error.InvalidArguments
    else
        net.Ip4Address.loopback(0);
    return quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = address },
        .{ .max_datagram_size = 4096 },
    );
}

const Shared = struct {
    server: *one_rtt.Connection,
    target_bytes: u64,
    received_bytes: u64 = 0,
    error_value: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Shared) void {
        defer self.done.store(true, .release);
        self.receive() catch |err| {
            self.error_value = err;
        };
    }

    fn receive(self: *Shared) !void {
        const io = self.server.endpoint.io;
        const deadline = std.Io.Clock.Timestamp.fromNow(
            io,
            .{ .raw = std.Io.Duration.fromSeconds(30), .clock = .awake },
        );
        while (self.received_bytes < self.target_bytes) {
            if (self.error_value) |err| return err;
            self.server.visitPacketServicingTimersDeadline(
                deadline,
                self,
                visit,
            ) catch |err| switch (err) {
                error.Timeout => {
                    std.debug.print(
                        "server timeout received={d}/{d} path0_pn={d} path1_pn={d}\n",
                        .{
                            self.received_bytes,
                            self.target_bytes,
                            self.server.path0.space.expected_packet_number,
                            if (self.server.pathState(1)) |p| p.space.expected_packet_number else 0,
                        },
                    );
                    return error.BenchTimeout;
                },
                else => return err,
            };
        }
    }

    fn visit(self: *Shared, packet: one_rtt.ReceivedPacketView) error{}!void {
        for (packet.frames) |frame| {
            if (frame == .stream) {
                self.received_bytes += frame.stream.data.len;
            }
        }
        // The visitor receive path already answers extra-path packets with
        // PATH_ACK; only path 0 needs the caller's cumulative ACK.
        if (packet.path_id != 0) return;
        _ = self.server.sendAckForPacketIfNeeded(
            packet.packet_number,
            packet.frames,
        ) catch |err| {
            if (self.error_value == null) self.error_value = err;
        };
    }
};

fn sendOnPathWaiting(
    client: *one_rtt.Connection,
    path_id: u32,
    frames: []const quic.Frame,
    deadline: std.Io.Clock.Timestamp,
) !void {
    while (true) {
        client.sendOnPath(path_id, frames) catch |err| switch (err) {
            error.PacingLimited, error.CongestionLimited => {
                client.servicePacketServicingTimersDeadline(deadline) catch |service_err| switch (service_err) {
                    error.Timeout => return error.BenchTimeout,
                    else => return service_err,
                };
                continue;
            },
            else => return err,
        };
        return;
    }
}

const max_bench_batch = 16;

fn serviceClient(
    client: *one_rtt.Connection,
    deadline: std.Io.Clock.Timestamp,
) !void {
    client.servicePacketServicingTimersDeadline(deadline) catch |err| switch (err) {
        error.Timeout => return error.BenchTimeout,
        else => return err,
    };
}

/// Send up to `batch_len` single-frame packets on one path and advance `sent`
/// by the bytes the socket accepted. Congestion, pacing and flow-control
/// refusals service timers (ACKs release credit) and retry the remaining
/// prefix.
fn sendBatch(
    client: *one_rtt.Connection,
    path_id: u32,
    buffer: []const u8,
    chunk_size: usize,
    batch_len: usize,
    total_bytes: u64,
    sent: *u64,
    deadline: std.Io.Clock.Timestamp,
) !void {
    // One call submits exactly one batch so the caller can alternate paths.
    // A partial socket send rebuilds only the remainder of this batch, and
    // loops instead of recursing so a long transfer cannot exhaust the stack.
    const batch_end = @min(
        sent.* +| @as(u64, batch_len) *| chunk_size,
        total_bytes,
    );
    var frames_storage: [max_bench_batch]quic.Frame = undefined;
    var packets_storage: [max_bench_batch][]const quic.Frame = undefined;
    var lengths: [max_bench_batch]usize = undefined;
    while (sent.* < batch_end) {
        var start = sent.*;
        var count: usize = 0;
        while (count < batch_len and start < batch_end) : (count += 1) {
            const this_len: usize = @intCast(@min(
                @as(u64, chunk_size),
                batch_end - start,
            ));
            frames_storage[count] = .{ .stream = .{
                .stream_id = 0,
                .offset = start,
                .data = buffer[0..this_len],
                .fin = start + this_len == total_bytes,
            } };
            packets_storage[count] = frames_storage[count..][0..1];
            lengths[count] = this_len;
            start += this_len;
        }
        if (count == 0) return;
        const result = client.sendManyProgressOnPath(
            path_id,
            packets_storage[0..count],
            null,
        ) catch |err| switch (err) {
            error.PacingLimited, error.CongestionLimited => {
                try serviceClient(client, deadline);
                continue;
            },
            else => return err,
        };
        if (result.sent_count == 0) {
            // Defensive: never spin on a zero-progress success.
            try serviceClient(client, deadline);
            continue;
        }
        var advanced: u64 = 0;
        for (0..result.sent_count) |index| advanced += lengths[index];
        sent.* += advanced;
        if (result.sent_count != count) {
            // The socket refused the tail; service ACKs before rebuilding the
            // remaining prefix.
            try serviceClient(client, deadline);
        }
    }
}

fn runOnce(
    allocator: std.mem.Allocator,
    io: std.Io,
    mode: Mode,
    total_bytes: u64,
    chunk_size: usize,
    batch_len: usize,
    path_ack_threshold: u64,
    path_ack_delay_us: u64,
    alias: bool,
) !f64 {
    var server_endpoint = try bindBenchEndpoint(
        allocator,
        io,
        if (alias) "127.0.0.1" else null,
    );
    defer server_endpoint.deinit();
    var client_endpoint = try bindBenchEndpoint(
        allocator,
        io,
        if (alias) "127.0.0.2" else null,
    );
    defer client_endpoint.deinit();
    var client_endpoint_b: ?quic.runtime.Endpoint = if (alias)
        try bindBenchEndpoint(allocator, io, "127.0.0.3")
    else
        null;
    defer if (client_endpoint_b) |*endpoint| endpoint.deinit();
    if (alias) {
        std.debug.print(
            "alias_ports server={d} client_a={d} client_b={d}\n",
            .{
                server_endpoint.address().ip4.port,
                client_endpoint.address().ip4.port,
                if (client_endpoint_b) |endpoint| endpoint.address().ip4.port else 0,
            },
        );
    }

    const client_cid = [_]u8{ 0x0a, 0x0b, 0x0c, 0x0d };
    const server_cid = [_]u8{ 0x1a, 0x1b, 0x1c, 0x1d };
    const client_keys = quic.protection.deriveAes128Keys(
        [_]u8{0x31} ** quic.protection.secret_len,
    );
    const server_keys = quic.protection.deriveAes128Keys(
        [_]u8{0x32} ** quic.protection.secret_len,
    );

    var client = try one_rtt.Connection.init(&client_endpoint, .{
        .peer = server_endpoint.address(),
        .receive_keys = server_keys,
        .send_keys = client_keys,
        .local_connection_id = &client_cid,
        .peer_connection_id = &server_cid,
        .local_initial_max_path_id = 1,
        .peer_initial_max_path_id = 1,
        .max_extra_paths = 1,
        .enable_pacing = false,
        .max_datagram_size = 4096,
    });
    defer client.deinit();
    var server = try one_rtt.Connection.init(&server_endpoint, .{
        .peer = client_endpoint.address(),
        .receive_keys = client_keys,
        .send_keys = server_keys,
        .local_connection_id = &server_cid,
        .peer_connection_id = &client_cid,
        .local_endpoint = .server,
        .local_initial_max_path_id = 1,
        .peer_initial_max_path_id = 1,
        .max_extra_paths = 1,
        .enable_pacing = false,
        .max_datagram_size = 4096,
        .local_path_ack_eliciting_threshold = path_ack_threshold,
        .local_path_max_ack_delay_us = path_ack_delay_us,
    });
    defer server.deinit();

    if (mode == .dual) {
        const path1 = try client.addPath(1, 1, null);
        path1.validated = true;
        // The alias arm carries path 1 over a second client socket; the server
        // still answers on the primary client address so one service loop can
        // drain both paths' ACKs.
        if (client_endpoint_b) |*endpoint_b| {
            try client.setPathLocalEndpoint(1, endpoint_b);
        }
        _ = try server.addPath(1, 1, null);
        server.pathState(1).?.validated = true;
        const server_token = [_]u8{0x44} ** 16;
        try server.sendPathNewConnectionId(1, "benc", server_token);
        var server_datagram = try client_endpoint.receiveBytes();
        defer server_datagram.deinit(allocator);
        var server_packet = try client.processReceivedBytesOnPathAt(
            1,
            server_endpoint.address(),
            server_datagram.bytes,
            .not_ect,
            null,
        );
        defer server_packet.deinit(allocator);

        // Both directions need a path-bound CID; otherwise the peer's
        // PATH_ACKs would be addressed to the primary CID and route to path 0.
        const client_token = [_]u8{0x45} ** 16;
        try client.sendPathNewConnectionId(1, "cben", client_token);
        // The client's automatic PATH_ACK for "benc" arrives first.
        var ack_datagram = try server_endpoint.receiveBytes();
        defer ack_datagram.deinit(allocator);
        var ack_packet = try server.processReceivedBytesOnPathAt(
            1,
            ack_datagram.from,
            ack_datagram.bytes,
            .not_ect,
            null,
        );
        defer ack_packet.deinit(allocator);
        var client_datagram = try server_endpoint.receiveBytes();
        defer client_datagram.deinit(allocator);
        var client_packet = try server.processReceivedBytesOnPathAt(
            1,
            client_datagram.from,
            client_datagram.bytes,
            .not_ect,
            null,
        );
        defer client_packet.deinit(allocator);
    }

    const buffer = try allocator.alloc(u8, chunk_size);
    defer allocator.free(buffer);
    for (buffer, 0..) |*byte, index| byte.* = @intCast(index % 251);

    var shared = Shared{ .server = &server, .target_bytes = total_bytes };
    const thread = try std.Thread.spawn(.{}, Shared.run, .{&shared});
    var joined = false;
    defer if (!joined) thread.join();

    const started = std.Io.Clock.awake.now(io);
    const send_deadline = std.Io.Clock.Timestamp.fromNow(
        io,
        .{ .raw = std.Io.Duration.fromSeconds(60), .clock = .awake },
    );
    var sent: u64 = 0;
    var chunk_index: u64 = 0;
    while (sent < total_bytes) {
        if (batch_len <= 1) {
            const this_len: usize = @intCast(@min(
                @as(u64, chunk_size),
                total_bytes - sent,
            ));
            const frame = quic.Frame{ .stream = .{
                .stream_id = 0,
                .offset = sent,
                .data = buffer[0..this_len],
                .fin = sent + this_len == total_bytes,
            } };
            const frames = [_]quic.Frame{frame};
            if (mode == .dual and chunk_index % 2 == 1) {
                sendOnPathWaiting(&client, 1, &frames, send_deadline) catch |err| {
                    std.debug.print(
                        "path1 send error chunk={d} sent={d}: {s}\n",
                        .{ chunk_index, sent, @errorName(err) },
                    );
                    return err;
                };
            } else {
                client.sendWithDeadline(&frames, send_deadline) catch |err| {
                    std.debug.print(
                        "path0 send error chunk={d} sent={d}: {s}\n",
                        .{ chunk_index, sent, @errorName(err) },
                    );
                    return err;
                };
            }
            sent += this_len;
        } else {
            const path_id: u32 = if (mode == .dual and
                chunk_index % 2 == 1) 1 else 0;
            sendBatch(
                &client,
                path_id,
                buffer,
                chunk_size,
                batch_len,
                total_bytes,
                &sent,
                send_deadline,
            ) catch |err| {
                std.debug.print(
                    "batch send error path={d} chunk={d} sent={d}: {s}\n",
                    .{ path_id, chunk_index, sent, @errorName(err) },
                );
                return err;
            };
        }
        chunk_index += 1;
    }
    // Loopback bursts can drop datagrams. Keep servicing ACKs and PTO
    // retransmissions until the server reports the full byte count; without
    // this drain the client would stop sending and the server would time out.
    const drain_deadline = std.Io.Clock.Timestamp.fromNow(
        io,
        .{ .raw = std.Io.Duration.fromSeconds(30), .clock = .awake },
    );
    while (!shared.done.load(.acquire)) {
        client.servicePacketServicingTimersDeadline(drain_deadline) catch |err| switch (err) {
            error.Timeout => {
                if (shared.done.load(.acquire)) break;
                std.debug.print("client drain timeout\n", .{});
                return error.BenchTimeout;
            },
            else => return err,
        };
    }
    thread.join();
    joined = true;
    if (shared.error_value) |err| {
        std.debug.print(
            "server error after {d}/{d} bytes: {s}\n",
            .{ shared.received_bytes, total_bytes, @errorName(err) },
        );
        return err;
    }
    if (alias) {
        const path0_stats = client.pathStats(0).?;
        const path1_stats = client.pathStats(1);
        std.debug.print(
            "alias_stats mode={s} path0_sent={d} path0_recv={d} path1_sent={d} path1_recv={d}\n",
            .{
                modeName(mode),
                path0_stats.bytes_sent,
                path0_stats.bytes_received,
                if (path1_stats) |stats| stats.bytes_sent else 0,
                if (path1_stats) |stats| stats.bytes_received else 0,
            },
        );
    }
    const elapsed = started.durationTo(std.Io.Clock.awake.now(io));
    return @as(f64, @floatFromInt(elapsed.nanoseconds)) /
        @as(f64, std.time.ns_per_s);
}

fn modeName(mode: Mode) []const u8 {
    return switch (mode) {
        .single => "single",
        .dual => "dual",
    };
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();
    var total_bytes: u64 = 8 * 1024 * 1024;
    var chunk_size: usize = 2048;
    var rounds: usize = 4;
    var batch_len: usize = 1;
    var path_ack_threshold: u64 = 1;
    var path_ack_delay_us: u64 = 0;
    var alias = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--bytes")) {
            total_bytes = try std.fmt.parseInt(
                u64,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--chunk")) {
            chunk_size = try std.fmt.parseInt(
                usize,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--rounds")) {
            rounds = try std.fmt.parseInt(
                usize,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--batch")) {
            batch_len = try std.fmt.parseInt(
                usize,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--path-ack")) {
            path_ack_threshold = try std.fmt.parseInt(
                u64,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--path-ack-delay-us")) {
            path_ack_delay_us = try std.fmt.parseInt(
                u64,
                args.next() orelse return error.InvalidArguments,
                10,
            );
        } else if (std.mem.eql(u8, arg, "--alias")) {
            alias = true;
        } else {
            std.debug.print("usage: netz-quic-multipath-bench [--bytes N] [--chunk N] [--rounds N] [--batch N] [--path-ack N] [--path-ack-delay-us N] [--alias]\n", .{});
            return error.InvalidArguments;
        }
    }
    if (total_bytes == 0 or chunk_size == 0 or rounds == 0 or
        batch_len == 0 or batch_len > max_bench_batch or
        path_ack_threshold == 0)
    {
        return error.InvalidArguments;
    }

    var single_total: f64 = 0;
    var dual_total: f64 = 0;
    for (0..rounds) |round| {
        const order = if (round % 2 == 0)
            [_]Mode{ .single, .dual }
        else
            [_]Mode{ .dual, .single };
        for (order) |mode| {
            const seconds = try runOnce(
                allocator,
                io,
                mode,
                total_bytes,
                chunk_size,
                batch_len,
                path_ack_threshold,
                path_ack_delay_us,
                alias,
            );
            const mib_s = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / seconds;
            std.debug.print(
                "round={d} mode={s} bytes={d} batch={d} path_ack={d}/{d}us seconds={d:.6} mib_s={d:.2}\n",
                .{
                    round,
                    modeName(mode),
                    total_bytes,
                    batch_len,
                    path_ack_threshold,
                    path_ack_delay_us,
                    seconds,
                    mib_s,
                },
            );
            switch (mode) {
                .single => single_total += mib_s,
                .dual => dual_total += mib_s,
            }
        }
    }
    const round_count: f64 = @floatFromInt(rounds);
    std.debug.print(
        "mean single={d:.2} MiB/s dual={d:.2} MiB/s ratio={d:.3}\n",
        .{
            single_total / round_count,
            dual_total / round_count,
            dual_total / single_total,
        },
    );
}
