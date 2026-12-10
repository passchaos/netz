//! RFC 9484 CONNECT-IP over HTTP/3.
//!
//! One Extended CONNECT association carries both planes: reliable
//! configuration Capsules on the request/response streams and Context ID 0 IP
//! packets in QUIC DATAGRAMs. The client requests `0.0.0.0/32`, the server
//! assigns `192.0.2.7/32`, and each side sends one structurally valid IP
//! packet. A wildcard (`*`) request scope keeps the example local; production
//! deployments resolve and authorize the scope before accepting.
//!
//! The Capsules use the typed ADDRESS_REQUEST/ADDRESS_ASSIGN codecs and a
//! bound `ConfigurationState`, so both sides validate request IDs and apply
//! the peer snapshot transactionally.

const std = @import("std");
const netz = @import("netz");

const client_packet = [_]u8{
    0x45, 0x00, 0x00, 0x14, // IPv4, IHL 5, total length 20
    0x00, 0x00, 0x00, 0x00, // identification, flags/fragment
    0x40, 0x11, 0x00, 0x00, // TTL 64, UDP, checksum
    192, 0, 2, 7, // source 192.0.2.7
    198, 51, 100, 9, // destination 198.51.100.9
};

const server_packet = [_]u8{
    0x60, 0x00, 0x00, 0x00, // IPv6, payload length 0
    0x00, 0x00, 0x3b, 0x40, // no next header, hop limit 64
    0x20, 0x01, 0x0d, 0xb8,
    0,    0,    0,    0,
    0,    0,    0,    0,    0, 0, 0, 1, // 2001:db8::1
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 2, // 2001:db8::2
};

const request_id: u62 = 7;

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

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
        "HTTP/3 CONNECT-IP server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    // Proxy side: accept the tunnel, assign an address, and echo one packet.
    const ServerTask = struct {
        server: *netz.http3.runtime.HandshakeServer,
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

            var scope_storage: [128]u8 = undefined;
            const scope = try session.acceptConnectIp(
                message.stream_id,
                head.request,
                &scope_storage,
            );
            std.debug.print(
                "server accepted CONNECT-IP scope \"{s}\"\n",
                .{scope.target},
            );

            // The bound state must outlive the Session that references it.
            var configuration = netz.http3.connect_ip.ConfigurationState.init(
                self.server.allocator,
                .{},
            );
            defer configuration.deinit();
            var ip = try session.connectIpSession(message.stream_id);
            defer ip.deinit();
            try ip.bindConfigurationState(&configuration);

            var capsule = try ip.receiveCapsuleWithTimeout(.fromSeconds(5));
            defer capsule.deinit(self.server.allocator);
            var requests = try netz.http3.connect_ip.capsules
                .parseAddressRequest(capsule.value);
            const request = (try requests.next()) orelse
                return error.MissingAddressRequest;
            std.debug.print(
                "server received ADDRESS_REQUEST id={d}\n",
                .{request.request_id},
            );

            const assigned = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
                .request_id = request.request_id,
                .address = .{ .ipv4 = .{ 192, 0, 2, 7 } },
                .prefix_length = 32,
            }};
            var assignment_storage: [64]u8 = undefined;
            const assignment = try netz.http3.connect_ip.capsules
                .writeAddressAssignInto(&assignment_storage, &assigned);
            try ip.sendCapsuleWithTimeout(assignment, .fromSeconds(5));

            var packet_storage: [netz.http3.connect_ip.max_ip_packet_size]u8 =
                undefined;
            const incoming = try ip.receiveIntoWithTimeout(
                &packet_storage,
                .fromSeconds(5),
            );
            if (!std.mem.eql(u8, incoming.payload, &client_packet)) {
                return error.PacketMismatch;
            }
            try ip.sendWithTimeout(&server_packet, .fromSeconds(5));
            std.debug.print(
                "server assigned 192.0.2.7/32 and answered the IP packet\n",
                .{},
            );
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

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
    const stream_id = try client.startConnectIp(
        .{},
        "localhost",
        &path_storage,
    );

    // CONNECT-IP keeps the CONNECT stream attached for configuration
    // Capsules, so the response head arrives through the streaming reader.
    var ip_session: ?netz.http3.runtime.ConnectIpClientSession = null;
    while (ip_session == null) {
        var event = (try client.receiveResponseEventWithDeadline(
            stream_id,
            deadline,
        )) orelse continue;
        defer event.deinit(allocator);
        switch (event) {
            .head => |head| switch (head) {
                .response => |response| {
                    ip_session = try client.acceptConnectIpResponse(
                        stream_id,
                        response,
                    );
                },
                .request => return error.UnexpectedResponse,
            },
            else => return error.UnexpectedResponse,
        }
    }
    // The bound state must outlive the Session that references it.
    var configuration = netz.http3.connect_ip.ConfigurationState.init(
        allocator,
        .{},
    );
    defer configuration.deinit();
    var ip = ip_session.?;
    defer ip.deinit();
    try ip.bindConfigurationState(&configuration);

    const requested = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
        .request_id = request_id,
        .address = .{ .ipv4 = .{ 0, 0, 0, 0 } },
        .prefix_length = 32,
    }};
    var request_storage: [64]u8 = undefined;
    const request = try netz.http3.connect_ip.capsules
        .writeAddressRequestInto(&request_storage, &requested);
    try ip.sendCapsuleWithDeadline(request, deadline);
    try ip.sendWithDeadline(&client_packet, deadline);

    // The datagram and the Capsule travel on different planes; either order
    // can surface, and the session retains both until read.
    var incoming = try ip.receiveWithDeadline(deadline);
    defer incoming.deinit(allocator);
    if (!std.mem.eql(u8, incoming.payload, &server_packet)) {
        return error.PacketMismatch;
    }
    var assignment = try ip.receiveCapsuleWithDeadline(deadline);
    defer assignment.deinit(allocator);
    var assignments = try netz.http3.connect_ip.capsules
        .parseAddressAssign(assignment.value);
    const assigned = (try assignments.next()) orelse
        return error.MissingAddressAssign;
    std.debug.print(
        "client received ADDRESS_ASSIGN id={d} (192.0.2.7/32)\n",
        .{assigned.request_id},
    );
    std.debug.print(
        "client received the server IP packet ({d} bytes)\n",
        .{incoming.payload.len},
    );

    server_task.await(io);
    if (server_state.err) |err| return err;
}
