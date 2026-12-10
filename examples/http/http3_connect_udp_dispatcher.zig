//! RFC 9298 CONNECT-UDP through the shared-endpoint dispatcher relay.
//!
//! This is the production proxy shape: `EndpointServer` remains the only QUIC
//! UDP reader, while `ConnectUdpDispatcherRelay` races it against one
//! application-owned UDP socket per association. The client uses the blocking
//! `openConnectUdpWithTimeout` helper and exchanges one datagram with a
//! loopback echo target.

const std = @import("std");
const netz = @import("netz");

const net = std.Io.net;
const settings = netz.http3.Settings{
    .enable_connect_protocol = true,
    .h3_datagram = true,
};
const limits: netz.http3.runtime.Limits = .{ .quic = .{
    .max_datagram_size = 4096,
    .max_frames_per_datagram = 16,
} };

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

    const server_cid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .random = [_]u8{0xd5} ** 32,
                .x25519_secret_key = [_]u8{0xd6} ** 32,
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
        "CONNECT-UDP dispatcher server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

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
            var storage: [64]u8 = undefined;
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
    var echo_state = Echo{ .socket = &echo_socket, .io = io };
    var echo_task = io.async(Echo.run, .{&echo_state});
    defer echo_task.cancel(io);

    const ServerTask = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        server: *netz.http3.runtime.HandshakeServer,
        relayed: u64 = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var endpoint = try netz.http3.runtime.EndpointServer.init(
                self.server,
                .{
                    .max_pending_handshakes = 1,
                    .inbox_capacity = 8,
                    .handshake_timeout_ms = 2_000,
                },
            );
            defer endpoint.deinit();
            var relays = try netz.http3.runtime.ConnectUdpDispatcherRelay.init(
                self.allocator,
                self.io,
                &endpoint,
                .{
                    .max_relays = 1,
                    .max_queued_target_datagrams = 4,
                    .max_queued_target_bytes = 4096,
                    .per_relay_turn_budget = 4,
                },
            );
            defer relays.deinit();

            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            while (true) {
                var event = (try relays.pumpOnce(
                    &versions,
                    .{ .clock = .awake, .raw = .fromMilliseconds(5) },
                )) orelse continue;
                defer event.deinit(self.allocator);
                switch (event) {
                    .relay_closed => |relay_closed| {
                        if (relay_closed.reason == .association_closed) {
                            try relays.tryFinishResponse(relay_closed.key);
                        }
                        self.relayed =
                            relay_closed.stats.session_to_udp_datagrams +
                            relay_closed.stats.udp_to_session_datagrams;
                        std.debug.print(
                            "server relay closed ({t}): {d} datagrams\n",
                            .{ relay_closed.reason, self.relayed },
                        );
                        return;
                    },
                    .endpoint => |*endpoint_event| switch (endpoint_event.*) {
                        .request => |*request| switch (request.request) {
                            .message => |message| switch (message.value) {
                                .head => |head_value| switch (head_value) {
                                    .request => |head| {
                                        var host_storage: [128]u8 = undefined;
                                        const target = try endpoint.session(
                                            request.connection_handle,
                                        ).?.tryAcceptConnectUdp(
                                            message.stream_id,
                                            head,
                                            &host_storage,
                                        );
                                        const target_address =
                                            try net.IpAddress.parseIp4(
                                                target.host,
                                                target.port,
                                            );
                                        var socket = try net.IpAddress.bind(
                                            &.{ .ip4 = .loopback(0) },
                                            self.io,
                                            .{
                                                .mode = .dgram,
                                                .protocol = .udp,
                                            },
                                        );
                                        var socket_owned = true;
                                        defer if (socket_owned) {
                                            socket.close(self.io);
                                        };
                                        const key =
                                            netz.http3.runtime
                                                .ConnectUdpDispatcherRelay.Key{
                                                .connection_handle = request.connection_handle,
                                                .stream_id = message.stream_id,
                                            };
                                        try relays.register(
                                            key,
                                            socket,
                                            target_address,
                                        );
                                        socket_owned = false;
                                        std.debug.print(
                                            "server registered relay for {s}:{d}\n",
                                            .{ target.host, target.port },
                                        );
                                    },
                                    .response => return error.UnexpectedResponse,
                                },
                                .push_promise,
                                .data_available,
                                .trailers,
                                .finished,
                                => {},
                            },
                            .reset => return error.UnexpectedReset,
                        },
                        .connected => {},
                        .closed, .handshake_failed, .unrouted => {
                            return error.UnexpectedEndpointEvent;
                        },
                    },
                }
            }
        }
    };
    var server_state = ServerTask{
        .allocator = allocator,
        .io = io,
        .server = &server,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8 };
    const client_cid = [_]u8{ 0xe9, 0xea, 0xeb, 0xec };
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
                .random = [_]u8{0xed} ** 32,
                .x25519_secret_key = [_]u8{0xee} ** 32,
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
    var udp = try client.openConnectUdpWithTimeout(
        .{
            .host = "127.0.0.1",
            .port = echo_socket.address.ip4.port,
        },
        "localhost",
        &path_storage,
        .fromSeconds(5),
    );
    defer udp.deinit();
    try udp.sendWithDeadline("dispatcher relay", deadline);
    var incoming = try udp.receiveWithDeadline(deadline);
    defer incoming.deinit(allocator);
    if (!std.mem.eql(u8, incoming.payload, "dispatcher relay")) {
        return error.EchoMismatch;
    }
    // FIN the request stream so the dispatcher observes a normal association
    // close rather than a reset.
    try client.sendRequestBody(udp.stream_id, &.{}, true);
    try client.closeConnectDatagramAssociation(udp.stream_id);

    server_task.await(io);
    echo_task.await(io);
    if (server_state.err) |err| return err;
    if (echo_state.err) |err| return err;
    std.debug.print(
        "CONNECT-UDP dispatcher ok: echoed \"{s}\" through {d} relayed datagrams\n",
        .{ incoming.payload, server_state.relayed },
    );
}
