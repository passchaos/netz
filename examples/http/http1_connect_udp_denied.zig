//! HTTP/1.1 CONNECT-UDP policy denial and transport abort.
//!
//! The H1.1 Upgrade mapping has no independent CONNECT stream: a non-101
//! response fails the upgrade after the peer already left HTTP. The blocking
//! helper reports `error.InvalidResponse` and aborts the byte stream, so the
//! client must open a new connection for subsequent requests. This example
//! rejects one CONNECT-UDP target, then reconnects for a normal GET.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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
    std.debug.print(
        "HTTP/1.1 CONNECT-UDP policy server listening on http://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http1.runtime.Server,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            // First connection: reject the CONNECT-UDP upgrade.
            {
                var connection = try self.server.accept();
                defer connection.close();
                var request = try connection.readConnectUdpRequestWithTimeout(
                    .fromSeconds(5),
                );
                defer request.deinit(self.allocator);
                std.debug.print(
                    "server rejected upgrade target {s}\n",
                    .{request.request.target},
                );
                try connection.writeResponse(.{
                    .status = 403,
                    .body = "denied by policy",
                    .request_method = .GET,
                });
            }

            // Second connection: the client reconnects for a normal request.
            {
                var connection = try self.server.accept();
                defer connection.close();
                var request = try connection.readRequest(.{});
                defer request.deinit(self.allocator);
                try connection.writeResponse(.{
                    .status = 200,
                    .body = "after rejection",
                    .request_method = request.request.method,
                });
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const limits: netz.http1.runtime.Limits = .{
        .max_head_bytes = 4096,
        .max_body_bytes = 4096,
    };
    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer client.close();

    const template = try netz.http3.connect_udp.UriTemplate.compile(
        "http://localhost/.well-known/masque/udp/{target_host}/{target_port}/",
    );
    var uri_storage: [256]u8 = undefined;
    const denied = client.openConnectUdpWithTimeout(
        template,
        .{ .host = "denied.example", .port = 53 },
        &.{},
        &uri_storage,
        .fromSeconds(5),
    );
    if (denied) |session| {
        var value = session;
        value.deinit();
        return error.UnexpectedAccept;
    } else |err| switch (err) {
        error.InvalidResponse => {},
        else => return err,
    }
    std.debug.print(
        "client observed InvalidResponse; the H1 transport was aborted\n",
        .{},
    );

    // The failed upgrade consumed the connection; use a new one. The raw
    // address connect does not infer an authority, so supply Host explicitly.
    var reconnected = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer reconnected.close();
    var host_storage: [64]u8 = undefined;
    const host = try std.fmt.bufPrint(
        &host_storage,
        "127.0.0.1:{d}",
        .{server.address().ip4.port},
    );
    var response = try reconnected.request(.{ .target = "/after", .host = host });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.response.body, "after rejection")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "HTTP/1.1 CONNECT-UDP policy ok: rejected, reconnected, body=\"{s}\"\n",
        .{response.response.body},
    );
}
