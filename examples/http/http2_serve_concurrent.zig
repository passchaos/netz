//! Bounded concurrent HTTP/2 connections with `Server.serveConcurrent`.
//!
//! The server accepts exactly two connections and serves them on independent
//! tasks. Both clients connect before either request so the accept loop can
//! reach its bound, then each connection exchanges one request.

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
        fn handle(
            _: *@This(),
            request: netz.http2.runtime.OwnedRequest,
        ) netz.http2.runtime.Error!netz.http2.runtime.ResponseOptions {
            _ = request;
            return .{ .status = 200, .body = "served" };
        }
    };

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        context: Handler = .{},
        successes: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var result = try shared.server.serveConcurrent(
                Handler,
                &shared.context,
                Handler.handle,
                2,
            );
            defer result.deinit();
            if (result.firstError()) |err| return err;
            shared.successes = result.successCount();
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    // Both connections must exist before the accept loop completes, so connect
    // first and only then exchange requests.
    var first = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer first.close();
    var second = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer second.close();

    var first_response = try first.request(.{
        .path = "/one",
        .authority = "localhost",
    });
    defer first_response.deinit(allocator);
    var second_response = try second.request(.{
        .path = "/two",
        .authority = "localhost",
    });
    defer second_response.deinit(allocator);
    if (!std.mem.eql(u8, first_response.body, "served") or
        !std.mem.eql(u8, second_response.body, "served"))
    {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.successes != 2) return error.UnexpectedSuccessCount;
    std.debug.print(
        "HTTP/2 serveConcurrent ok: connections=2 successes={d}\n",
        .{shared.successes},
    );
}
