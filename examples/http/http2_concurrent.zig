//! Concurrent HTTP/2 stream handlers on one connection.
//!
//! `Connection.serveConcurrentStreams` owns the frame reader and runs one
//! handler per accepted stream. Two streams upload bodies at the same time;
//! each handler responds independently and the client reads both by stream
//! order.

const std = @import("std");
const netz = @import("netz");

const first_body = "alpha-request";
const second_body = "beta-request";

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer server.deinit();

    const Context = struct {
        io: std.Io,
        first_written: std.Io.Event = .unset,
        lengths: [2]usize = .{ 0, 0 },

        fn handle(
            self: *@This(),
            stream: *netz.http2.runtime.Connection.ConcurrentStream,
        ) anyerror!void {
            const head = stream.head();
            const index: usize = if (std.mem.eql(u8, head.path, "/first"))
                0
            else if (std.mem.eql(u8, head.path, "/second"))
                1
            else
                return error.UnexpectedPath;

            var buffer: [64]u8 = undefined;
            var filled: usize = 0;
            while (try stream.nextBody(
                buffer[filled..],
                .fromNow(self.io, .{
                    .raw = .fromSeconds(5),
                    .clock = .awake,
                }),
            )) |count| {
                filled += count;
            }
            self.lengths[index] = filled;

            // The blocking client reads responses in stream order, so keep
            // stream 3's response behind stream 1 while both bodies are still
            // consumed concurrently.
            if (index == 1) try self.first_written.wait(self.io);
            try stream.startResponse(.{ .status = 200 });
            try stream.writeData("response-", false);
            try stream.writeData(if (index == 0) "first" else "second", true);
            if (index == 0) self.first_written.set(self.io);
        }
    };

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        shutdown: std.Io.Event = .unset,
        context: Context,
        summary: ?netz.http2.runtime.concurrent.Summary = null,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            shared.summary = try connection.serveConcurrentStreams(
                Context,
                &shared.context,
                Context.handle,
                .{
                    .max_streams = 2,
                    .shutdown = &shared.shutdown,
                },
            );
        }
    };

    var shared = Shared{
        .server = &server,
        .context = .{ .io = io },
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();

    var first = try client.startRequest(.{
        .method = "POST",
        .path = "/first",
        .authority = "localhost",
        .body_length = first_body.len,
    });
    defer first.deinit();
    var second = try client.startRequest(.{
        .method = "POST",
        .path = "/second",
        .authority = "localhost",
        .body_length = second_body.len,
    });
    defer second.deinit();
    try first.write(first_body);
    try first.finish();
    try second.write(second_body);
    try second.finish();

    var first_response = try first.readResponseWithTimeout(.fromSeconds(5));
    defer first_response.deinit(allocator);
    var second_response = try second.readResponseWithTimeout(.fromSeconds(5));
    defer second_response.deinit(allocator);
    if (!std.mem.eql(u8, first_response.body, "response-first") or
        !std.mem.eql(u8, second_response.body, "response-second"))
    {
        return error.UnexpectedResponse;
    }

    shared.shutdown.set(io);
    server_task.await(io);
    if (shared.err) |err| return err;
    const summary = shared.summary orelse return error.MissingSummary;
    if (summary.accepted != 2 or
        summary.completed != 2 or
        summary.failed != 0)
    {
        return error.UnexpectedSummary;
    }
    if (shared.context.lengths[0] != first_body.len or
        shared.context.lengths[1] != second_body.len)
    {
        return error.UnexpectedBodyLength;
    }
    std.debug.print(
        "HTTP/2 concurrent ok: streams={d} completed={d} failed={d}\n",
        .{ summary.accepted, summary.completed, summary.failed },
    );
}
