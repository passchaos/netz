//! HTTP/2 over cleartext via the HTTP/1.1 `Upgrade: h2c` mechanism.
//!
//! The first request is an HTTP/1.1 Upgrade request. The server answers 101,
//! switches the connection to HTTP/2, and treats the original request as
//! stream 1. This complements `run-http2-h2c`, which uses prior knowledge.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const limits: netz.http2.runtime.Limits = .{
        .max_frame_payload = 4096,
        .max_body_bytes = 4096,
    };
    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();
    std.debug.print(
        "h2c Upgrade server listening on http://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http2.runtime.Server,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var upgrade = try self.server.acceptUpgradeWithTimeout(
                .fromSeconds(5),
            );
            defer upgrade.deinit(self.allocator);
            if (upgrade.stream_id != 1) return error.UnexpectedStream;
            const request = upgrade.request.request;
            std.debug.print(
                "server upgraded {s} {s} body=\"{s}\"\n",
                .{ request.method.string(), request.target, request.body },
            );
            try upgrade.connection.writeResponse(upgrade.stream_id, .{
                .status = 200,
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .body = "hello from h2c upgrade",
            });
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "http://localhost:{d}/upgrade",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);

    var response = try netz.http2.runtime.Client.requestUriUpgrade(
        allocator,
        io,
        uri,
        .{
            .method = "POST",
            .body = "upgrade body",
            .trailers = &.{.{
                .name = "x-upgrade-complete",
                .value = "yes",
            }},
        },
        limits,
    );
    defer response.deinit(allocator);

    server_task.await(io);
    if (task.err) |err| return err;
    if (!std.mem.eql(u8, response.body, "hello from h2c upgrade")) {
        return error.UnexpectedBody;
    }
    std.debug.print(
        "h2c Upgrade client received {d}: {s}\n",
        .{ response.status, response.body },
    );
}
