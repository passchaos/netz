const std = @import("std");
const netz = @import("netz");
const CountingAllocator = @import("support").counting_allocator
    .CountingAllocator;

const default_body_bytes: usize = 1024 * 1024;
const default_warmup_iterations: usize = 20;
const default_iterations: usize = 100;

const Options = struct {
    body_bytes: usize = default_body_bytes,
    warmup_iterations: usize = default_warmup_iterations,
    iterations: usize = default_iterations,
    stats: bool = false,
};

pub fn main(init: std.process.Init) !void {
    const options = try parseOptions(init);
    if (options.body_bytes == 0 or options.iterations == 0) {
        return error.InvalidArguments;
    }
    var counting = CountingAllocator.init(std.heap.smp_allocator);
    const allocator = if (options.stats)
        counting.allocator()
    else
        std.heap.smp_allocator;
    const payload = try allocator.alloc(u8, options.body_bytes);
    defer allocator.free(payload);
    @memset(payload, 'x');

    const limits: netz.http2.runtime.Limits = .{
        .max_body_bytes = options.body_bytes,
    };

    var backend = try netz.runtime.Backend.init(std.heap.smp_allocator);
    defer backend.deinit();
    const io = backend.io();
    // Give the server its own backend/thread, matching the Hyper fixture's
    // dedicated server runtime instead of cooperatively sharing the client's
    // executor.
    var server_backend = try netz.runtime.Backend.init(std.heap.smp_allocator);
    defer server_backend.deinit();
    const server_io = server_backend.io();
    var server = try netz.http2.runtime.Server.listen(
        allocator,
        server_io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        payload: []const u8,
        total: usize,
        completed_exchanges: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            for (0..shared.total) |_| {
                var request = try connection.readRequest();
                defer request.deinit(shared.server.allocator);
                if (!std.mem.eql(u8, request.body, shared.payload)) {
                    return error.UnexpectedRequestBody;
                }
                try connection.writeResponse(request.stream_id, .{
                    .body = shared.payload,
                });
                shared.completed_exchanges += 1;
            }
        }
    };
    var shared = Shared{
        .server = &server,
        .payload = payload,
        .total = options.warmup_iterations + options.iterations,
    };
    const server_thread = try std.Thread.spawn(.{}, Shared.run, .{&shared});
    var server_joined = false;
    defer if (!server_joined) server_thread.join();

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer client.close();

    for (0..options.warmup_iterations) |_| {
        try exchange(&client, allocator, payload);
    }

    const started = nowNs(io);
    for (0..options.iterations) |_| {
        try exchange(&client, allocator, payload);
    }
    const elapsed = nowNs(io) -| started;

    server_thread.join();
    server_joined = true;
    if (shared.err) |err| return err;
    if (shared.completed_exchanges !=
        options.warmup_iterations + options.iterations)
    {
        return error.UnexpectedServerExchangeCount;
    }
    const wire_body_bytes = @as(u64, options.body_bytes) * 2 *
        options.iterations;
    const mebibytes_per_second = if (elapsed == 0)
        0
    else
        (wire_body_bytes * std.time.ns_per_s) /
            (elapsed * 1024 * 1024);
    std.debug.print(
        \\HTTP/2 h2c streaming body benchmark
        \\  io backend: zio-std-io
        \\  mode: fixed
        \\  body bytes/direction: {d}
        \\  warmup iterations: {d}
        \\  iterations: {d}
        \\  ns/round-trip: {d}
        \\  aggregate body MiB/s: {d}
        \\  checksum: {d}
        \\
    , .{
        options.body_bytes,
        options.warmup_iterations,
        options.iterations,
        elapsed / options.iterations,
        mebibytes_per_second,
        std.hash.Wyhash.hash(0, payload),
    });
    std.debug.print(
        "record=config implementation=netz protocol=http2 transport=h2c " ++
            "workload=streaming-body benchmark_scope=same-application-shape " ++
            "client_io=zio-std-io server_io=zio-std-io " ++
            "connection_scope=persistent mode=fixed body_bytes={d} " ++
            "warmup={d} iterations={d}\n",
        .{
            options.body_bytes,
            options.warmup_iterations,
            options.iterations,
        },
    );
    std.debug.print(
        "record=result implementation=netz protocol=http2 transport=h2c " ++
            "workload=streaming-body benchmark_scope=same-application-shape " ++
            "client_io=zio-std-io server_io=zio-std-io " ++
            "connection_scope=persistent mode=fixed body_bytes={d} " ++
            "warmup={d} iterations={d} " ++
            "measured_body_bytes={d} server_received_requests={d} " ++
            "elapsed_ns={d} ns_per_roundtrip={d} " ++
            "aggregate_MiB_s={d} complete=true\n",
        .{
            options.body_bytes,
            options.warmup_iterations,
            options.iterations,
            wire_body_bytes,
            options.warmup_iterations + options.iterations,
            elapsed,
            elapsed / options.iterations,
            mebibytes_per_second,
        },
    );
    if (options.stats) counting.snapshot().print();
}

fn exchange(
    client: *netz.http2.runtime.Connection,
    allocator: std.mem.Allocator,
    payload: []const u8,
) !void {
    var response = try client.request(.{
        .method = "POST",
        .path = "/body",
        .scheme = "http",
        .authority = "localhost",
        .body = payload,
    });
    defer response.deinit(allocator);
    if (response.status != 200 or
        !std.mem.eql(u8, response.body, payload))
    {
        return error.UnexpectedResponseBody;
    }
}

fn parseOptions(init: std.process.Init) !Options {
    var options: Options = .{};
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--mode=fixed")) {
            // Fixed bodies are the aligned workload with the Hyper fixture.
        } else if (std.mem.startsWith(u8, arg, "--body-bytes=")) {
            options.body_bytes = try std.fmt.parseInt(
                usize,
                arg["--body-bytes=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--warmup=")) {
            options.warmup_iterations = try std.fmt.parseInt(
                usize,
                arg["--warmup=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--iterations=")) {
            options.iterations = try std.fmt.parseInt(
                usize,
                arg["--iterations=".len..],
                10,
            );
        } else if (std.mem.eql(u8, arg, "--stats")) {
            options.stats = true;
        } else {
            return error.InvalidArguments;
        }
    }
    if (options.iterations == 0) return error.InvalidArguments;
    return options;
}

fn nowNs(io: std.Io) u64 {
    const timestamp = std.Io.Clock.awake.now(io).nanoseconds;
    if (timestamp <= 0) return 0;
    return std.math.cast(u64, timestamp) orelse std.math.maxInt(u64);
}
