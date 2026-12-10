//! HTTP/2 CONNECT-UDP policy denial and connection reuse.
//!
//! The proxy rejects one target with an Extended CONNECT response body and
//! accepts a second target on the same h2 connection. The blocking client
//! helper reports `error.InvalidStatus` for the denied association and leaves
//! the connection usable for the next request.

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
        .enable_connect_protocol = true,
        .max_frame_payload = 4096,
        .max_body_bytes = 128 * 1024,
    };
    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/2 CONNECT-UDP policy server listening on http://127.0.0.1:{d}\n",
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
            var connection = try self.server.accept();
            defer connection.close();

            for (0..2) |_| {
                var request = try connection.readConnectUdpRequestWithTimeout(
                    .fromSeconds(5),
                );
                defer request.deinit(self.allocator);
                var host_storage: [128]u8 = undefined;
                const target = try netz.http3.connect_udp.parseDefaultPath(
                    request.path,
                    &host_storage,
                );
                if (std.mem.eql(u8, target.host, "denied.example")) {
                    try connection.rejectExtendedConnectWithBody(
                        request.stream_id,
                        403,
                        &.{},
                        "denied by policy",
                        &.{},
                    );
                    std.debug.print(
                        "server denied target {s}:{d}\n",
                        .{ target.host, target.port },
                    );
                    continue;
                }

                var accepted = try connection.acceptConnectUdpDefault(
                    request,
                    &host_storage,
                );
                defer accepted.session.deinit();
                var storage: [64]u8 = undefined;
                const incoming = try accepted.session.receiveIntoWithTimeout(
                    &storage,
                    .fromSeconds(5),
                );
                try accepted.session.sendWithTimeout(
                    incoming.payload,
                    .fromSeconds(5),
                );
                std.debug.print(
                    "server accepted target {s}:{d} and echoed {d} bytes\n",
                    .{
                        target.host,
                        target.port,
                        incoming.payload.len,
                    },
                );
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer client.close();
    const template = try netz.http3.connect_udp.UriTemplate.compile(
        "https://localhost/.well-known/masque/udp/{target_host}/{target_port}/",
    );
    var path_storage: [192]u8 = undefined;

    const denied = client.openConnectUdpWithTimeout(
        template,
        .{ .host = "denied.example", .port = 53 },
        &.{},
        &path_storage,
        .fromSeconds(5),
    );
    if (denied) |session| {
        var value = session;
        value.deinit();
        return error.UnexpectedAccept;
    } else |err| switch (err) {
        error.InvalidStatus => {},
        else => return err,
    }
    std.debug.print("client observed the policy denial (InvalidStatus)\n", .{});

    var session = try client.openConnectUdpWithTimeout(
        template,
        .{ .host = "allowed.example", .port = 53 },
        &.{},
        &path_storage,
        .fromSeconds(5),
    );
    defer session.deinit();
    try session.sendWithTimeout("allowed payload", .fromSeconds(5));
    var response_storage: [64]u8 = undefined;
    const incoming = try session.receiveIntoWithTimeout(
        &response_storage,
        .fromSeconds(5),
    );
    if (!std.mem.eql(u8, incoming.payload, "allowed payload")) {
        return error.EchoMismatch;
    }
    try session.closeWrite();

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "HTTP/2 CONNECT-UDP policy ok: denied then echoed \"{s}\"\n",
        .{incoming.payload},
    );
}
