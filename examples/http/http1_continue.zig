//! HTTP/1.1 `Expect: 100-continue` over cleartext TCP.
//!
//! The client sends the request head, waits for the server's 100 Continue,
//! then writes the body. The server's `readRequest` auto-answers the expect
//! handshake before reading the body and echoes it in the response.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http1.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            var request = try connection.readRequest(.{});
            defer request.deinit(shared.server.allocator);
            try connection.writeResponse(.{
                .body = request.request.body,
                .request_method = request.request.method,
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();

    const payload = "body sent only after 100 Continue";
    var writer = try client.startRequest(.{
        .method = .POST,
        .target = "/upload",
        .host = "localhost",
        .headers = &.{.{ .name = "Expect", .value = "100-continue" }},
        .body_length = payload.len,
    });
    defer writer.deinit();

    switch (try writer.waitForContinue()) {
        .proceed => {},
        .final_response => |response| {
            var owned = response;
            owned.deinit(allocator);
            return error.UnexpectedFinalResponse;
        },
    }
    try writer.write(payload);
    try writer.finish();
    var response = try writer.readResponse();
    defer response.deinit(allocator);

    server_task.await(io);
    if (shared.err) |err| return err;
    if (!std.mem.eql(u8, response.response.body, payload)) {
        return error.UnexpectedBody;
    }
    std.debug.print(
        "HTTP/1 100-continue ok: status={d} body={s}\n",
        .{ response.response.status, response.response.body },
    );
}
