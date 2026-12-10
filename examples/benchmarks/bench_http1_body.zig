const std = @import("std");
const netz = @import("netz");
const CountingAllocator = @import("support").counting_allocator
    .CountingAllocator;

const default_body_bytes: usize = 1024 * 1024;
const default_chunk_bytes: usize = 16 * 1024;
const default_warmup_iterations: usize = 20;
const default_iterations: usize = 100;

const Mode = enum {
    fixed,
    chunked,
};

/// Where the server's zio runtime is created. `main` keeps the historical
/// shape (listener and backend created on the client thread, so the spawned
/// server thread has no executor and falls back to blocking poll + direct
/// syscalls). `thread` gives the server thread its own runtime, matching the
/// Hyper fixture's dedicated server runtime.
const ServerBackend = enum {
    main,
    thread,
};

/// Where the measured client loop runs. `main` runs it on the thread that
/// created the client runtime (zio task context, io_uring). `thread` runs it
/// on a spawned thread that shares the same backend but has no zio executor,
/// so every operation takes the blocking poll + direct-syscall path.
const ClientBackend = enum {
    main,
    thread,
};

const Options = struct {
    mode: Mode = .fixed,
    body_bytes: usize = default_body_bytes,
    chunk_bytes: usize = default_chunk_bytes,
    warmup_iterations: usize = default_warmup_iterations,
    iterations: usize = default_iterations,
    stats: bool = false,
    server_backend: ServerBackend = .main,
    client_backend: ClientBackend = .main,
    coalesce_head: bool = true,
};

pub fn main(init: std.process.Init) !void {
    const options = try parseOptions(init);
    if (options.body_bytes == 0 or options.chunk_bytes == 0 or
        options.body_bytes % options.chunk_bytes != 0)
    {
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
    const chunks = try chunkSlices(
        allocator,
        payload,
        options.chunk_bytes,
    );
    defer allocator.free(chunks);

    var backend = try netz.runtime.Backend.init(std.heap.smp_allocator);
    defer backend.deinit();
    const io = backend.io();

    const Shared = struct {
        allocator: std.mem.Allocator,
        options: Options,
        payload: []const u8,
        chunks: []const []const u8,
        /// Set in `.main` mode: the listener was created on the main thread.
        main_server: ?*netz.http1.runtime.Server = null,
        /// Set in `.thread` mode once the server runtime is listening.
        ready: std.atomic.Value(bool) = .init(false),
        address: ?std.Io.net.IpAddress = null,
        listen_err: ?anyerror = null,
        completed_exchanges: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            switch (shared.options.server_backend) {
                .main => runFallible(shared, shared.main_server.?) catch |err| {
                    shared.err = err;
                },
                .thread => {
                    var server_backend = netz.runtime.Backend.init(shared.allocator) catch |err| {
                        shared.publish(null, err);
                        return;
                    };
                    defer server_backend.deinit();
                    var server = netz.http1.runtime.Server.listen(
                        shared.allocator,
                        server_backend.io(),
                        .{ .ip4 = .loopback(0) },
                        .{
                            .max_head_bytes = 4096,
                            .max_body_bytes = shared.options.body_bytes,
                        },
                    ) catch |err| {
                        shared.publish(null, err);
                        return;
                    };
                    defer server.deinit();
                    shared.publish(server.address(), null);
                    runFallible(shared, &server) catch |err| {
                        shared.err = err;
                    };
                },
            }
        }

        fn publish(shared: *@This(), address: ?std.Io.net.IpAddress, err: ?anyerror) void {
            shared.address = address;
            shared.listen_err = err;
            shared.ready.store(true, .release);
        }

        fn waitReady(shared: *@This()) !std.Io.net.IpAddress {
            while (!shared.ready.load(.acquire)) {
                std.Thread.yield() catch {};
            }
            if (shared.listen_err) |err| return err;
            return shared.address.?;
        }

        fn runFallible(shared: *@This(), server: *netz.http1.runtime.Server) !void {
            var connection = try server.accept();
            defer connection.close();
            const Context = struct {
                bytes: usize = 0,
                checksum: u64 = 0,

                fn consume(self: *@This(), data: []const u8) !void {
                    self.bytes += data.len;
                    if (data.len != 0) {
                        self.checksum +%= data[0];
                        self.checksum +%= data[data.len - 1];
                    }
                }
            };
            const total = shared.options.warmup_iterations +
                shared.options.iterations;
            for (0..total) |_| {
                var context: Context = .{};
                var request = try connection.readRequestStreaming(
                    &context,
                    Context.consume,
                );
                defer request.deinit(server.allocator);
                if (request.body_bytes != shared.options.body_bytes or
                    context.bytes != shared.options.body_bytes)
                {
                    return error.UnexpectedRequestBody;
                }
                std.mem.doNotOptimizeAway(context.checksum);
                var response = try connection.startResponse(.{
                    .body_length = if (shared.options.mode == .fixed)
                        shared.options.body_bytes
                    else
                        null,
                    .request_method = request.method,
                    .coalesce_head = shared.options.coalesce_head,
                });
                defer response.deinit();
                if (shared.options.mode == .fixed) {
                    try response.write(shared.payload);
                } else {
                    try response.writeChunks(shared.chunks);
                }
                try response.finish();
                shared.completed_exchanges += 1;
            }
        }
    };
    var main_server_backend: ?netz.runtime.Backend = null;
    defer if (main_server_backend) |*server_backend| server_backend.deinit();
    var main_server: ?netz.http1.runtime.Server = null;
    defer if (main_server) |*server| server.deinit();
    if (options.server_backend == .main) {
        main_server_backend = try netz.runtime.Backend.init(std.heap.smp_allocator);
        main_server = try netz.http1.runtime.Server.listen(
            allocator,
            main_server_backend.?.io(),
            .{ .ip4 = .loopback(0) },
            .{
                .max_head_bytes = 4096,
                .max_body_bytes = options.body_bytes,
            },
        );
    }

    var shared = Shared{
        .allocator = allocator,
        .options = options,
        .payload = payload,
        .chunks = chunks,
    };
    if (main_server) |*server| shared.main_server = server;
    const server_thread = try std.Thread.spawn(.{}, Shared.run, .{&shared});
    var server_joined = false;
    defer if (!server_joined) server_thread.join();

    const server_address = if (main_server) |server|
        server.address()
    else
        try shared.waitReady();

    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server_address,
        .{
            .max_head_bytes = 4096,
            .max_body_bytes = options.body_bytes,
        },
    );
    defer client.close();

    const ClientRun = struct {
        client: *netz.http1.runtime.Client,
        options: Options,
        payload: []const u8,
        chunks: []const []const u8,
        io: std.Io,
        elapsed: u64 = 0,
        checksum: u64 = 0,
        err: ?anyerror = null,

        const Context = struct {
            bytes: usize = 0,
            checksum: u64 = 0,

            fn consume(self: *@This(), data: []const u8) !void {
                self.bytes += data.len;
                if (data.len != 0) {
                    self.checksum +%= data[0];
                    self.checksum +%= data[data.len - 1];
                }
            }
        };

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            for (0..self.options.warmup_iterations) |_| {
                self.checksum +%= try exchange(
                    self.client,
                    self.options,
                    self.payload,
                    self.chunks,
                    Context,
                );
            }

            const started = nowNs(self.io);
            for (0..self.options.iterations) |_| {
                self.checksum +%= try exchange(
                    self.client,
                    self.options,
                    self.payload,
                    self.chunks,
                    Context,
                );
            }
            self.elapsed = nowNs(self.io) -| started;
        }
    };
    var client_run = ClientRun{
        .client = &client,
        .options = options,
        .payload = payload,
        .chunks = chunks,
        .io = io,
    };
    var client_thread: ?std.Thread = null;
    if (options.client_backend == .thread) {
        client_thread = try std.Thread.spawn(.{}, ClientRun.run, .{&client_run});
    } else {
        client_run.run();
    }
    if (client_thread) |thread| thread.join();
    if (client_run.err) |err| return err;
    const checksum = client_run.checksum;
    const elapsed = client_run.elapsed;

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
        \\HTTP/1 streaming body benchmark
        \\  io backend: zio-std-io
        \\  server backend: {s}
        \\  client backend: {s}
        \\  coalesce head: {}
        \\  mode: {s}
        \\  body bytes/direction: {d}
        \\  chunk bytes: {d}
        \\  warmup iterations: {d}
        \\  iterations: {d}
        \\  ns/round-trip: {d}
        \\  aggregate body MiB/s: {d}
        \\  checksum: {d}
        \\
    , .{
        @tagName(options.server_backend),
        @tagName(options.client_backend),
        options.coalesce_head,
        @tagName(options.mode),
        options.body_bytes,
        options.chunk_bytes,
        options.warmup_iterations,
        options.iterations,
        elapsed / options.iterations,
        mebibytes_per_second,
        checksum,
    });
    std.debug.print(
        "record=config implementation=netz protocol=http1 transport=tcp " ++
            "workload=streaming-body benchmark_scope=same-application-shape " ++
            "client_io=zio-std-io server_io=zio-std-io server_backend={s} " ++
            "client_backend={s} coalesce_head={} connection_scope=persistent mode={s} body_bytes={d} " ++
            "chunk_bytes={d} warmup={d} iterations={d}\n",
        .{
            @tagName(options.server_backend),
            @tagName(options.client_backend),
            options.coalesce_head,
            @tagName(options.mode),
            options.body_bytes,
            options.chunk_bytes,
            options.warmup_iterations,
            options.iterations,
        },
    );
    std.debug.print(
        "record=result implementation=netz protocol=http1 transport=tcp " ++
            "workload=streaming-body benchmark_scope=same-application-shape " ++
            "client_io=zio-std-io server_io=zio-std-io server_backend={s} " ++
            "client_backend={s} coalesce_head={} connection_scope=persistent mode={s} body_bytes={d} " ++
            "chunk_bytes={d} warmup={d} iterations={d} " ++
            "measured_body_bytes={d} server_received_requests={d} " ++
            "elapsed_ns={d} ns_per_roundtrip={d} " ++
            "aggregate_MiB_s={d} complete=true\n",
        .{
            @tagName(options.server_backend),
            @tagName(options.client_backend),
            options.coalesce_head,
            @tagName(options.mode),
            options.body_bytes,
            options.chunk_bytes,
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
    client: *netz.http1.runtime.Client,
    options: Options,
    payload: []const u8,
    chunks: []const []const u8,
    comptime Context: type,
) !u64 {
    var writer = try client.startRequest(.{
        .method = .POST,
        .target = "/body",
        .host = "localhost",
        .body_length = if (options.mode == .fixed)
            options.body_bytes
        else
            null,
        .coalesce_head = options.coalesce_head,
    });
    defer writer.deinit();
    if (options.mode == .fixed) {
        try writer.write(payload);
    } else {
        try writer.writeChunks(chunks);
    }
    try writer.finish();

    var context: Context = .{};
    var response = try writer.readResponseStreaming(
        &context,
        Context.consume,
    );
    defer response.deinit(client.allocator);
    if (response.body_bytes != options.body_bytes or
        context.bytes != options.body_bytes)
    {
        return error.UnexpectedResponseBody;
    }
    return context.checksum;
}

fn chunkSlices(
    allocator: std.mem.Allocator,
    payload: []const u8,
    chunk_bytes: usize,
) ![][]const u8 {
    const count = payload.len / chunk_bytes;
    const chunks = try allocator.alloc([]const u8, count);
    for (chunks, 0..) |*chunk, index| {
        const start = index * chunk_bytes;
        chunk.* = payload[start..][0..chunk_bytes];
    }
    return chunks;
}

fn parseOptions(init: std.process.Init) !Options {
    var options: Options = .{};
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--mode=fixed")) {
            options.mode = .fixed;
        } else if (std.mem.eql(u8, arg, "--mode=chunked")) {
            options.mode = .chunked;
        } else if (std.mem.startsWith(u8, arg, "--body-bytes=")) {
            options.body_bytes = try std.fmt.parseInt(
                usize,
                arg["--body-bytes=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--chunk-bytes=")) {
            options.chunk_bytes = try std.fmt.parseInt(
                usize,
                arg["--chunk-bytes=".len..],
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
        } else if (std.mem.eql(u8, arg, "--server-backend=main")) {
            options.server_backend = .main;
        } else if (std.mem.eql(u8, arg, "--server-backend=thread")) {
            options.server_backend = .thread;
        } else if (std.mem.eql(u8, arg, "--client-backend=main")) {
            options.client_backend = .main;
        } else if (std.mem.eql(u8, arg, "--client-backend=thread")) {
            options.client_backend = .thread;
        } else if (std.mem.eql(u8, arg, "--coalesce-head")) {
            options.coalesce_head = true;
        } else if (std.mem.eql(u8, arg, "--no-coalesce-head")) {
            options.coalesce_head = false;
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
