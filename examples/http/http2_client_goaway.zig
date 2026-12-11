//! HTTP/2 client GOAWAY.
//!
//! After one normal response the client announces GOAWAY with Last-Stream-ID 0
//! (it processed no server-initiated streams); the server reads the frame and
//! verifies the boundary, error code and debug data. This is the client-side
//! counterpart to the server GOAWAY example.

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
        observed: bool = false,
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
            try connection.writeResponse(request.stream_id, .{
                .body = "served",
            });

            var goaway = try connection.readGoAway();
            defer goaway.deinit(shared.server.allocator);
            if (goaway.goaway.last_stream_id != 0 or
                goaway.goaway.error_code != .no_error or
                !std.mem.eql(u8, goaway.goaway.debug_data, "client done"))
            {
                return error.UnexpectedGoAway;
            }
            shared.observed = true;
        }
    };
    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();
    var response = try client.request(.{
        .path = "/goaway",
        .authority = "localhost",
    });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "served")) {
        return error.UnexpectedBody;
    }
    try client.sendGoAway(0, .no_error, "client done");

    server_task.await(io);
    if (shared.err) |err| return err;
    if (!shared.observed) return error.MissingGoAway;
    std.debug.print(
        "HTTP/2 client GOAWAY ok: last_stream_id=0 error_code=no_error\n",
        .{},
    );
}
