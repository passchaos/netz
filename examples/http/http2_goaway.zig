//! HTTP/2 graceful shutdown with a server GOAWAY.
//!
//! The server announces a Last-Stream-ID bound before reading the request.
//! Stream 1 is still served; the client classifies stream 3 as safe to retry
//! and must not reuse the connection.

const std = @import("std");
const netz = @import("netz");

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

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared.server) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(server_ptr: *netz.http2.runtime.Server) !void {
            var connection = try server_ptr.accept();
            defer connection.close();
            // Announce the shutdown bound first: stream 1 is still served,
            // while stream 3 and above are guaranteed not to be processed.
            try connection.sendGoAway(1, .no_error, "");

            var request = try connection.readRequest();
            defer request.deinit(server_ptr.allocator);
            try connection.writeResponse(request.stream_id, .{
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .body = "last",
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var connection = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer connection.close();

    var response = try connection.request(.{
        .method = "GET",
        .path = "/last",
        .scheme = "http",
        .authority = "localhost",
    });
    defer response.deinit(allocator);
    if (response.status != 200 or
        !std.mem.eql(u8, response.body, "last"))
    {
        return error.UnexpectedResponse;
    }
    server_task.await(io);
    if (shared.err) |err| return err;

    const last_stream = connection.peerGoAwayLastStreamId() orelse
        return error.MissingGoAway;
    if (last_stream != 1) return error.UnexpectedGoAway;
    if (connection.goAwayRetryDisposition(1) != .may_have_been_processed) {
        return error.UnexpectedDisposition;
    }
    if (connection.goAwayRetryDisposition(3) != .safe_to_retry) {
        return error.UnexpectedDisposition;
    }
    if (connection.isReusable()) return error.UnexpectedReuse;
    std.debug.print(
        "HTTP/2 GOAWAY ok: last_stream={d} retry(3)=safe_to_retry " ++
            "reusable=false\n",
        .{last_stream},
    );
}
