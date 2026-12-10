//! RFC 9484 CONNECT-IP through the shared H3 endpoint dispatcher.
//!
//! The endpoint remains the only QUIC UDP reader. Each accepted CONNECT-IP
//! session is driven with the nonblocking `tryAcceptConnectIp`,
//! `pollReceiveCapsule`/`pollReceiveInto` and `trySendCapsule`/`trySend`
//! surface, then finished with `observePeerFinished` + `tryCloseWrite`.
//! The client uses the blocking `openConnectIpWithTimeout` helper.

const std = @import("std");
const netz = @import("netz");

const settings = netz.http3.Settings{
    .enable_connect_protocol = true,
    .h3_datagram = true,
};
const limits: netz.http3.runtime.Limits = .{ .quic = .{
    .max_datagram_size = 4096,
    .max_frames_per_datagram = 16,
} };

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
    0,    0,    0,    0,    0, 0, 0, 2, // 2001:db8::2
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 9, // 2001:db8::9
};

const request_id: u62 = 41;

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const server_cid = [_]u8{ 0xf1, 0xf2, 0xf3, 0xf4 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .random = [_]u8{0xf5} ** 32,
                .x25519_secret_key = [_]u8{0xf6} ** 32,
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
        "CONNECT-IP dispatcher server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        allocator: std.mem.Allocator,
        server: *netz.http3.runtime.HandshakeServer,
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

            var ip: ?netz.http3.runtime.ConnectIpServerSession = null;
            defer if (ip) |*session| session.deinit();
            var handle: ?@FieldType(
                netz.http3.runtime.EndpointRequestEvent,
                "connection_handle",
            ) = null;
            var saw_capsule = false;
            var saw_packet = false;
            var sent_capsule = false;
            var sent_packet = false;
            var peer_finished = false;
            var response_finished = false;
            var packet_storage: [128]u8 = undefined;
            var assignment_storage: [64]u8 = undefined;
            const assigned = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
                .request_id = request_id,
                .address = .{ .ipv4 = .{ 192, 0, 2, 7 } },
                .prefix_length = 32,
            }};
            const assignment = try netz.http3.connect_ip.capsules
                .writeAddressAssignInto(&assignment_storage, &assigned);

            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            while (!response_finished) {
                if (ip) |*session| {
                    if (!saw_capsule) {
                        if (try session.pollReceiveCapsule()) |capsule_value| {
                            var capsule = capsule_value;
                            defer capsule.deinit(self.allocator);
                            var requests = try netz.http3.connect_ip.capsules
                                .parseAddressRequest(capsule.value);
                            const request = (try requests.next()) orelse
                                return error.MissingAddressRequest;
                            if (request.request_id != request_id) {
                                return error.UnexpectedAddressRequest;
                            }
                            saw_capsule = true;
                            std.debug.print(
                                "server received ADDRESS_REQUEST id={d}\n",
                                .{request.request_id},
                            );
                        }
                    }
                    if (!saw_packet) {
                        if (try session.pollReceiveInto(&packet_storage)) |packet| {
                            if (!std.mem.eql(
                                u8,
                                packet.payload,
                                &client_packet,
                            )) {
                                return error.PacketMismatch;
                            }
                            saw_packet = true;
                        }
                    }
                    if (saw_capsule and !sent_capsule) {
                        session.trySendCapsule(assignment) catch |err| switch (err) {
                            error.PacingLimited,
                            error.CongestionLimited,
                            error.FlowControlBlocked,
                            => {},
                            else => return err,
                        };
                        sent_capsule = !session.writeInProgress();
                    }
                    if (saw_packet and !sent_packet) {
                        if (session.trySend(&server_packet)) |_| {
                            sent_packet = true;
                        } else |err| switch (err) {
                            error.PacingLimited, error.CongestionLimited => {},
                            else => return err,
                        }
                    }
                    if (saw_capsule and saw_packet and !peer_finished) {
                        if (session.pollReceiveCapsule()) |maybe_capsule| {
                            if (maybe_capsule) |capsule_value| {
                                var capsule = capsule_value;
                                capsule.deinit(self.allocator);
                            }
                        } else |err| switch (err) {
                            error.ConnectDatagramAssociationClosed => {
                                peer_finished = true;
                            },
                            else => return err,
                        }
                    }
                    if (peer_finished and sent_capsule and sent_packet and
                        !response_finished)
                    {
                        if (session.tryCloseWrite()) |_| {
                            response_finished = true;
                            std.debug.print(
                                "server assigned 192.0.2.7/32 and finished the response\n",
                                .{},
                            );
                        } else |err| switch (err) {
                            error.PacingLimited,
                            error.CongestionLimited,
                            error.FlowControlBlocked,
                            => {},
                            else => return err,
                        }
                    }
                }

                var event = (try endpoint.receiveOnce(
                    &versions,
                    .{ .clock = .awake, .raw = .fromMilliseconds(5) },
                )) orelse continue;
                defer event.deinit(self.allocator);
                switch (event) {
                    .connected => {},
                    .closed, .handshake_failed, .unrouted => {
                        return error.UnexpectedEndpointEvent;
                    },
                    .request => |*request| switch (request.request) {
                        .reset => return error.UnexpectedReset,
                        .message => |message| switch (message.value) {
                            .head => |head_value| switch (head_value) {
                                .response => return error.UnexpectedResponse,
                                .request => |request_head| {
                                    var target_storage: [64]u8 = undefined;
                                    const parent = endpoint.session(
                                        request.connection_handle,
                                    ) orelse return error.UnknownConnection;
                                    _ = try parent.tryAcceptConnectIp(
                                        message.stream_id,
                                        request_head,
                                        &target_storage,
                                    );
                                    ip = try parent.connectIpSession(
                                        message.stream_id,
                                    );
                                    handle = request.connection_handle;
                                },
                            },
                            .finished => if (ip) |*session| {
                                if (session.streamId() == message.stream_id) {
                                    session.observePeerFinished();
                                    peer_finished = true;
                                }
                            },
                            .data_available, .push_promise, .trailers => {},
                        },
                    },
                }
                if (handle) |value| {
                    try endpoint.dispatcher.refreshConnectionTimer(value);
                }
            }
        }
    };
    var server_state = ServerTask{
        .allocator = allocator,
        .server = &server,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const client_cid = [_]u8{ 0x09, 0x0a, 0x0b, 0x0c };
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
                .random = [_]u8{0x0d} ** 32,
                .x25519_secret_key = [_]u8{0x0e} ** 32,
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
    var ip = try client.openConnectIpWithTimeout(
        .{},
        "localhost",
        &path_storage,
        .fromSeconds(5),
    );
    defer ip.deinit();

    const requested = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
        .request_id = request_id,
        .address = .{ .ipv4 = .{ 0, 0, 0, 0 } },
        .prefix_length = 32,
    }};
    var request_storage: [64]u8 = undefined;
    const address_request = try netz.http3.connect_ip.capsules
        .writeAddressRequestInto(&request_storage, &requested);
    try ip.sendCapsuleWithDeadline(address_request, deadline);
    try ip.sendWithDeadline(&client_packet, deadline);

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
    if (assigned.request_id != request_id) {
        return error.UnexpectedAddressAssign;
    }
    try ip.closeWrite();
    const closed = ip.receiveCapsuleWithDeadline(deadline);
    if (closed) |capsule_value| {
        var capsule = capsule_value;
        capsule.deinit(allocator);
        return error.UnexpectedCapsule;
    } else |err| switch (err) {
        error.ConnectDatagramAssociationClosed => {},
        else => return err,
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "CONNECT-IP dispatcher ok: ASSIGN id={d}, packet={d} bytes\n",
        .{ assigned.request_id, incoming.payload.len },
    );
}
