//! RFC 9298 CONNECT-UDP (MASQUE) over cleartext HTTP/1.1.
//!
//! HTTP/1.1 uses the RFC 9298 Upgrade mapping: the client sends an
//! absolute-form GET with `Upgrade: connect-udp` and only starts sending
//! Capsule bytes after the validated 101 response. The proxy side accepts the
//! request with `acceptConnectUdpDefault` and hands the typed capsule session
//! to the shared `http3.connect_udp.relay` loop, which forwards two datagrams
//! to a loopback UDP echo target and back.
//!
//! The template scheme must match the transport: `http` for cleartext and
//! `https` behind TLS. The H2 and H3 examples use the same protocol model with
//! DATAGRAM Capsules and QUIC DATAGRAMs respectively.

const std = @import("std");
const netz = @import("netz");

const net = std.Io.net;
const max_udp_payload_size = netz.http3.connect_udp.max_udp_payload_size;
const payloads = [_][]const u8{ "h1 masque one", "h1 masque two" };

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var echo_socket = try net.IpAddress.bind(
        &.{ .ip4 = .loopback(0) },
        io,
        .{ .mode = .dgram, .protocol = .udp },
    );
    defer echo_socket.close(io);

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/1.1 CONNECT-UDP server listening on http://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    // Proxy side: validate the Upgrade request, then relay datagrams.
    const ServerTask = struct {
        server: *netz.http1.runtime.Server,
        target: net.IpAddress,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept();
            defer connection.close();

            var request = try connection.readConnectUdpRequestWithTimeout(
                .fromSeconds(5),
            );
            defer request.deinit(self.server.allocator);
            std.debug.print(
                "server received {s} {s}\n",
                .{
                    request.request.method.string(),
                    request.request.target,
                },
            );
            var host_storage: [128]u8 = undefined;
            var accepted = try connection.acceptConnectUdpDefault(
                request.request,
                &host_storage,
            );
            defer accepted.session.deinit();
            std.debug.print(
                "server accepted CONNECT-UDP for {s}:{d}\n",
                .{ accepted.target.host, accepted.target.port },
            );

            var relay_socket = try net.IpAddress.bind(
                &.{ .ip4 = .loopback(0) },
                self.server.io,
                .{ .mode = .dgram, .protocol = .udp },
            );
            defer relay_socket.close(self.server.io);

            var session_storage: [max_udp_payload_size]u8 = undefined;
            var udp_storage: [max_udp_payload_size]u8 = undefined;
            const result = try netz.http3.connect_udp.relay.run(
                netz.http1.runtime.ConnectUdpSession,
                self.server.io,
                &accepted.session,
                &relay_socket,
                &self.target,
                &session_storage,
                &udp_storage,
                .{
                    .max_forwarded_datagrams = payloads.len * 2,
                    .deadline = std.Io.Clock.Timestamp.fromNow(
                        self.server.io,
                        .{ .raw = .fromSeconds(5), .clock = .awake },
                    ),
                },
            );
            std.debug.print(
                "server relayed {d} datagrams ({d} to target, {d} to client)\n",
                .{
                    result.stats.forwardedDatagrams(),
                    result.stats.session_to_udp_datagrams,
                    result.stats.udp_to_session_datagrams,
                },
            );
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .target = echo_socket.address,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const Echo = struct {
        socket: *net.Socket,
        io: std.Io,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var storage: [max_udp_payload_size]u8 = undefined;
            for (payloads) |_| {
                const message = try self.socket.receiveTimeout(
                    self.io,
                    &storage,
                    .{ .duration = .{
                        .raw = .fromSeconds(5),
                        .clock = .awake,
                    } },
                );
                try self.socket.send(self.io, &message.from, message.data);
            }
        }
    };
    var echo_state = Echo{ .socket = &echo_socket, .io = io };
    var echo_task = io.async(Echo.run, .{&echo_state});
    defer echo_task.cancel(io);

    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();
    const template = try netz.http3.connect_udp.UriTemplate.compile(
        "http://localhost/.well-known/masque/udp/{target_host}/{target_port}/",
    );
    var uri_storage: [256]u8 = undefined;
    var session = try client.openConnectUdpWithTimeout(
        template,
        .{
            .host = "127.0.0.1",
            .port = echo_socket.address.ip4.port,
        },
        &.{},
        &uri_storage,
        .fromSeconds(5),
    );
    defer session.deinit();

    var response_storage: [128]u8 = undefined;
    for (payloads) |payload| {
        try session.sendWithTimeout(payload, .fromSeconds(5));
        const echoed = try session.receiveIntoWithTimeout(
            &response_storage,
            .fromSeconds(5),
        );
        if (!std.mem.eql(u8, echoed.payload, payload)) {
            return error.EchoMismatch;
        }
        std.debug.print(
            "client echoed {d} bytes: \"{s}\"\n",
            .{ echoed.payload.len, echoed.payload },
        );
    }
    try session.closeWrite();

    server_task.await(io);
    echo_task.await(io);
    if (server_state.err) |err| return err;
    if (echo_state.err) |err| return err;
}
