//! RFC 9484 CONNECT-IP policy denial and connection reuse.
//!
//! The proxy denies one scope with a non-2xx response and accepts a second
//! scope on the same HTTP/3 connection. The blocking client helper reports
//! `error.InvalidStatus` for the denied association and leaves the connection
//! usable for the next request. CONNECT-IP keeps the CONNECT stream attached,
//! so this also covers the attached-reader rejection path.

const std = @import("std");
const netz = @import("netz");

const settings = netz.http3.Settings{
    .enable_connect_protocol = true,
    .h3_datagram = true,
};
const limits: netz.http3.runtime.Limits = .{ .quic = .{
    .max_datagram_size = 4096,
    .max_frames_per_datagram = 8,
} };

const client_packet = [_]u8{
    0x45, 0x00, 0x00, 0x14, // IPv4, IHL 5, total length 20
    0x00, 0x00, 0x00, 0x00, // identification, flags/fragment
    0x40, 0x11, 0x00, 0x00, // TTL 64, UDP, checksum
    192, 0, 2, 51, // source 192.0.2.51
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

const request_id: u62 = 51;

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const server_cid = [_]u8{ 0x31, 0x32, 0x33, 0x34 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .random = [_]u8{0x35} ** 32,
                .x25519_secret_key = [_]u8{0x36} ** 32,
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
        "CONNECT-IP policy server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http3.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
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

            var handled: usize = 0;
            while (handled < 2) {
                var event = try session.receiveRequestEventWithTimeout(
                    .fromSeconds(5),
                );
                defer event.deinit(self.allocator);
                const message = switch (event) {
                    .message => |message| message,
                    .reset => continue,
                };
                const head = switch (message.value) {
                    .head => |head| head,
                    else => return error.UnexpectedEvent,
                };

                var scope_storage: [128]u8 = undefined;
                const scope = try netz.http3.connect_ip.parseDefaultPath(
                    head.request.path,
                    &scope_storage,
                );
                if (std.mem.eql(u8, scope.target, "denied.example")) {
                    try session.sendResponse(message.stream_id, .{
                        .status = 403,
                    });
                    std.debug.print(
                        "server denied scope {s}\n",
                        .{scope.target},
                    );
                    handled += 1;
                    continue;
                }

                _ = try session.acceptConnectIp(
                    message.stream_id,
                    head.request,
                    &scope_storage,
                );
                var ip = try session.connectIpSession(message.stream_id);
                defer ip.deinit();

                var capsule = try ip.receiveCapsuleWithTimeout(
                    .fromSeconds(5),
                );
                defer capsule.deinit(self.allocator);
                var requests = try netz.http3.connect_ip.capsules
                    .parseAddressRequest(capsule.value);
                const request = (try requests.next()) orelse
                    return error.MissingAddressRequest;
                if (request.request_id != request_id) {
                    return error.UnexpectedAddressRequest;
                }

                var packet_storage: [128]u8 = undefined;
                const incoming = try ip.receiveIntoWithTimeout(
                    &packet_storage,
                    .fromSeconds(5),
                );
                if (!std.mem.eql(u8, incoming.payload, &client_packet)) {
                    return error.PacketMismatch;
                }

                const assigned = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
                    .request_id = request_id,
                    .address = .{ .ipv4 = .{ 192, 0, 2, 51 } },
                    .prefix_length = 32,
                }};
                var assignment_storage: [64]u8 = undefined;
                const assignment = try netz.http3.connect_ip.capsules
                    .writeAddressAssignInto(&assignment_storage, &assigned);
                try ip.sendCapsuleWithTimeout(assignment, .fromSeconds(5));
                try ip.sendWithTimeout(&server_packet, .fromSeconds(5));
                try ip.closeWrite();
                std.debug.print(
                    "server accepted scope {s} and answered the IP packet\n",
                    .{scope.target},
                );
                handled += 1;
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48 };
    const client_cid = [_]u8{ 0x49, 0x4a, 0x4b, 0x4c };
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
                .random = [_]u8{0x4d} ** 32,
                .x25519_secret_key = [_]u8{0x4e} ** 32,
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
    const denied = client.openConnectIpWithTimeout(
        .{ .target = "denied.example" },
        "localhost",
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

    var ip = try client.openConnectIpWithTimeout(
        .{ .target = "allowed.example" },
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
        "CONNECT-IP policy ok: denied then ASSIGN id={d}, packet={d} bytes\n",
        .{ assigned.request_id, incoming.payload.len },
    );
}
