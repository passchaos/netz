//! HTTP/2 server push over cleartext h2c.
//!
//! The server answers `/` with `parent` and pushes `/style.css` with `css` on
//! a promised stream. The client enables push, consumes the promise and reads
//! the pushed response from the same connection.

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
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            var request = try connection.readRequest();
            defer request.deinit(shared.server.allocator);

            const pushed_stream = try connection.promisePush(
                request.stream_id,
                &.{
                    .{ .name = ":method", .value = "GET" },
                    .{ .name = ":path", .value = "/style.css" },
                    .{ .name = ":scheme", .value = "http" },
                    .{ .name = ":authority", .value = "localhost" },
                },
            );
            try connection.writeResponse(request.stream_id, .{
                .body = "parent",
            });
            try connection.writePushedResponse(pushed_stream, .{
                .body = "css",
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .max_frame_payload = 4096,
            .max_body_bytes = 4096,
            .enable_push = true,
        },
    );
    defer client.close();

    var parent = try client.request(.{
        .path = "/",
        .authority = "localhost",
    });
    defer parent.deinit(allocator);
    if (!std.mem.eql(u8, parent.body, "parent")) return error.UnexpectedBody;

    var promise = client.takePromisedRequest() orelse
        return error.MissingPushPromise;
    defer promise.deinit(allocator);
    var pushed = try client.readPushedResponse(promise);
    defer pushed.deinit(allocator);
    if (!std.mem.eql(u8, pushed.body, "css")) return error.UnexpectedBody;

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/2 server push ok: parent=parent pushed={s} promise_stream={d}\n",
        .{ pushed.body, promise.promised_stream_id },
    );
}
