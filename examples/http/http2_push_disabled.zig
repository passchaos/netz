//! HTTP/2 server push disabled by the client.
//!
//! The client connects with `enable_push = false`, so the server observes
//! `peerPushEnabled() == false`. A `promisePush` attempt is rejected with
//! `error.UnexpectedFrame`, and the ordinary response still completes without
//! a promised stream.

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
        push_disabled: bool = false,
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
            if (connection.peerPushEnabled()) {
                return error.UnexpectedPushEnabled;
            }
            shared.push_disabled = true;
            if (connection.promisePush(request.stream_id, &.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":path", .value = "/unused.css" },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":authority", .value = "localhost" },
            })) |_| {
                return error.UnexpectedPromise;
            } else |err| switch (err) {
                error.UnexpectedFrame => {},
                else => return err,
            }
            try connection.writeResponse(request.stream_id, .{
                .body = "no push",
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
            .enable_push = false,
        },
    );
    defer client.close();
    var response = try client.request(.{
        .path = "/",
        .authority = "localhost",
    });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "no push")) {
        return error.UnexpectedBody;
    }
    if (client.takePromisedRequest() != null) {
        return error.UnexpectedPromise;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (!shared.push_disabled) return error.MissingPushDisabled;
    std.debug.print(
        "HTTP/2 push disabled ok: server skipped PUSH_PROMISE, body=\"{s}\"\n",
        .{response.body},
    );
}
