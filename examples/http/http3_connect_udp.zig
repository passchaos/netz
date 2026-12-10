//! RFC 9298 CONNECT-UDP (MASQUE) over HTTP/3.
//!
//! A local HTTP/3 server accepts one Extended CONNECT request with
//! `:protocol = connect-udp`, relays the Context ID 0 datagram to a UDP echo
//! socket, and returns the echo over the same association. The client side
//! shows the typed session APIs: `startConnectUdp`,
//! `acceptConnectUdpResponse`, and the Context ID 0 `send`/`receive` forms.
//!
//! The relay target comes from the standards-defined default MASQUE URI
//! Template (`/.well-known/masque/udp/<host>/<port>/`). Applications remain
//! responsible for resolving and authorizing that target.

const std = @import("std");
const netz = @import("netz");

const net = std.Io.net;
const payload = "ping over CONNECT-UDP";

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    // UDP endpoint the proxy relays to. Loopback keeps the example local;
    // any host/port the application authorizes works the same way.
    var echo_socket = try net.IpAddress.bind(
        &.{ .ip4 = .loopback(0) },
        io,
        .{ .mode = .dgram, .protocol = .udp },
    );
    defer echo_socket.close(io);

    // RFC 9298 needs Extended CONNECT (RFC 8441) and HTTP Datagrams
    // (RFC 9297) enabled on both ends.
    const settings = netz.http3.Settings{
        .enable_connect_protocol = true,
        .h3_datagram = true,
    };
    const limits = netz.http3.runtime.Limits{ .quic = .{
        .max_datagram_size = 4096,
        .max_frames_per_datagram = 8,
    } };

    const server_cid = [_]u8{ 0x50, 0x51, 0x52, 0x53 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .random = [_]u8{0x54} ** 32,
                .x25519_secret_key = [_]u8{0x55} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .local_settings = settings,
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/3 CONNECT-UDP server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    // UDP echo target: reply to exactly one datagram.
    const EchoTask = struct {
        socket: *net.Socket,
        io: std.Io,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var storage: [netz.http3.connect_udp.max_udp_payload_size]u8 =
                undefined;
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
    };
    var echo_state = EchoTask{ .socket = &echo_socket, .io = io };
    var echo_task = io.async(EchoTask.run, .{&echo_state});
    defer echo_task.cancel(io);

    // Proxy side: accept the CONNECT-UDP association and relay one datagram
    // each way. A production proxy authorizes the target first; many
    // associations over one endpoint belong in
    // `http3.runtime.ConnectUdpDispatcherRelay`.
    const ServerTask = struct {
        server: *netz.http3.runtime.HandshakeServer,
        io: std.Io,
        relayed: usize = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            try session.ensureSettingsSent();

            var event = try session.receiveRequestEventWithTimeout(
                .fromSeconds(5),
            );
            defer event.deinit(self.server.allocator);
            const message = switch (event) {
                .message => |message| message,
                .reset => return error.RequestReset,
            };
            const head = switch (message.value) {
                .head => |head| head,
                else => return error.UnexpectedEvent,
            };

            var host_storage: [128]u8 = undefined;
            const target = try session.acceptConnectUdp(
                message.stream_id,
                head.request,
                &host_storage,
            );
            const target_address = try net.IpAddress.parseIp4(
                target.host,
                target.port,
            );
            std.debug.print(
                "server accepted CONNECT-UDP for {s}:{d}\n",
                .{ target.host, target.port },
            );

            var udp = try session.connectUdpSession(message.stream_id);
            defer udp.deinit();

            var relay_socket = try net.IpAddress.bind(
                &.{ .ip4 = .loopback(0) },
                self.io,
                .{ .mode = .dgram, .protocol = .udp },
            );
            defer relay_socket.close(self.io);

            var session_storage: [netz.http3.connect_udp.max_udp_payload_size]u8 =
                undefined;
            const incoming = try udp.receiveIntoWithTimeout(
                &session_storage,
                .fromSeconds(5),
            );
            try relay_socket.send(
                self.io,
                &target_address,
                incoming.payload,
            );

            var udp_storage: [netz.http3.connect_udp.max_udp_payload_size]u8 =
                undefined;
            const echoed = try relay_socket.receiveTimeout(
                self.io,
                &udp_storage,
                .{ .duration = .{
                    .raw = .fromSeconds(5),
                    .clock = .awake,
                } },
            );
            try udp.sendWithTimeout(echoed.data, .fromSeconds(5));
            self.relayed += 1;
            std.debug.print(
                "server relayed {d} bytes to the UDP target and back\n",
                .{incoming.payload.len},
            );
        }
    };
    var server_state = ServerTask{ .server = &server, .io = io };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    // Client: negotiate settings, open the association, exchange one
    // Context ID 0 payload.
    const original_dcid = [_]u8{ 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67 };
    const client_cid = [_]u8{ 0x68, 0x69, 0x6a, 0x6b };
    var client = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        limits,
        .{
            .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .random = [_]u8{0x6c} ** 32,
                .x25519_secret_key = [_]u8{0x6d} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .local_settings = settings,
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer client.deinit();

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{
        .raw = .fromSeconds(5),
        .clock = .awake,
    });
    try client.ensureSettingsSentOnce();
    _ = try client.receivePeerSettingsWithDeadline(deadline);

    var path_storage: [160]u8 = undefined;
    const stream_id = try client.startConnectUdp(
        .{ .host = "127.0.0.1", .port = echo_socket.address.ip4.port },
        "localhost",
        &path_storage,
    );

    // A detached CONNECT response is not a normal request stream: poll the
    // routed head while servicing connection timers.
    var response_head: ?netz.http3.DecodedResponseHead = null;
    while (response_head == null) {
        response_head = try client.pollDetachedResponseHead(stream_id);
        if (response_head == null) {
            try client.established.connection
                .servicePacketServicingTimersDeadline(deadline);
        }
    }
    var head = response_head.?;
    defer head.deinit(allocator);

    var udp = try client.acceptConnectUdpResponse(stream_id, head);
    defer udp.deinit();
    std.debug.print(
        "client association ready (max payload {d} bytes)\n",
        .{udp.maxPayloadSize().?},
    );

    try udp.sendWithDeadline(payload, deadline);
    var incoming = try udp.receiveWithDeadline(deadline);
    defer incoming.deinit(allocator);
    if (!std.mem.eql(u8, incoming.payload, payload)) {
        return error.EchoMismatch;
    }
    std.debug.print(
        "client received echoed payload: \"{s}\"\n",
        .{incoming.payload},
    );

    server_task.await(io);
    echo_task.await(io);
    if (server_state.err) |err| return err;
    if (echo_state.err) |err| return err;
}
