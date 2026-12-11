//! HTTP/2 server push cancellation.
//!
//! The server promises `/unused.css` alongside the parent response; the client
//! answers with RST_STREAM(CANCEL) instead of consuming it. The server observes
//! the reset and a later attempt to fulfill the promise fails with
//! `error.StreamReset`, preventing a cancellation race from producing pushed
//! HEADERS.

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
        canceled: bool = false,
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
                    .{ .name = ":path", .value = "/unused.css" },
                    .{ .name = ":scheme", .value = "http" },
                    .{ .name = ":authority", .value = "localhost" },
                },
            );
            try connection.writeResponse(request.stream_id, .{
                .body = "parent",
            });

            var reset = try connection.readResetStream();
            defer reset.deinit(shared.server.allocator);
            if (reset.reset.stream_id != pushed_stream or
                reset.reset.error_code != .cancel)
            {
                return error.UnexpectedReset;
            }
            shared.canceled = true;

            // The reservation remains as a cancellation tombstone until the
            // producer attempts to fulfill it.
            if (connection.writePushedResponse(pushed_stream, .{
                .body = "must not be sent",
            })) |_| {
                return error.PushedAfterCancel;
            } else |err| switch (err) {
                error.StreamReset => {},
                else => return err,
            }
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
    if (!std.mem.eql(u8, parent.body, "parent")) {
        return error.UnexpectedBody;
    }

    var promise = client.takePromisedRequest() orelse
        return error.MissingPromise;
    try client.cancelPushWithTimeout(&promise, .fromSeconds(1));

    server_task.await(io);
    if (shared.err) |err| return err;
    if (!shared.canceled) return error.MissingCancellation;
    std.debug.print(
        "HTTP/2 push cancel ok: client sent RST_STREAM(CANCEL), server observed it\n",
        .{},
    );
}
