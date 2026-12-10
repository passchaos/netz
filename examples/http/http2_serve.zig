//! HTTP/2 server convenience loop.
//!
//! `Server.serveConnection` accepts one connection, runs a bounded handler
//! loop with owned requests, and sends GOAWAY after the requested count. The
//! client sends both requests on one h2c connection.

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

    const Handler = struct {
        requests: usize = 0,

        fn handle(
            self: *@This(),
            request: netz.http2.runtime.OwnedRequest,
        ) netz.http2.runtime.Error!netz.http2.runtime.ResponseOptions {
            _ = request;
            self.requests += 1;
            return .{ .status = 200, .body = "served" };
        }
    };

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        handler: Handler = .{},
        served: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            shared.served = try shared.server.serveConnection(
                Handler,
                &shared.handler,
                Handler.handle,
                2,
            );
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

    for ([_][]const u8{ "/one", "/two" }) |path| {
        var response = try connection.request(.{
            .path = path,
            .authority = "localhost",
        });
        defer response.deinit(allocator);
        if (!std.mem.eql(u8, response.body, "served")) {
            return error.UnexpectedBody;
        }
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.served != 2 or shared.handler.requests != 2) {
        return error.UnexpectedServeCount;
    }
    std.debug.print(
        "HTTP/2 serve ok: requests=2 served={d} goaway=sent\n",
        .{shared.served},
    );
}
