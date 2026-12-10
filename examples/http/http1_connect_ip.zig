//! RFC 9484 CONNECT-IP over TLS HTTP/1.1.
//!
//! CONNECT-IP requires an encrypted transport, so the example uses the
//! HTTP/1.1 Upgrade mapping over TLS with a scoped request
//! (`192.0.2.0/24`, IP protocol 6). The vail TLS client pins the server's test
//! key, so certificate verification stays enabled without a public CA.
//!
//! One association carries the configuration Capsules (ADDRESS_REQUEST and
//! ADDRESS_ASSIGN) and one Context ID 0 IP packet in each direction through
//! the capsule session's ordered `.capsule`/`.payload` event stream.

const std = @import("std");
const netz = @import("netz");

const client_packet = [_]u8{
    0x45, 0x00, 0x00, 0x14, // IPv4, IHL 5, total length 20
    0x00, 0x00, 0x00, 0x00, // identification, flags/fragment
    0x40, 0x11, 0x00, 0x00, // TTL 64, UDP, checksum
    192, 0, 2, 11, // source 192.0.2.11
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

const request_id: u62 = 9;

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );

    var server = try netz.http1.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .identity = .{
            .certificate_chain = &.{&certificate_der},
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        } },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/1.1 TLS CONNECT-IP server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http1.runtime.TlsServer,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept();
            defer connection.close();

            var request = try connection.readConnectIpRequestWithTimeout(
                .fromSeconds(5),
            );
            defer request.deinit(self.server.allocator);
            var target_storage: [128]u8 = undefined;
            var accepted = try connection.acceptConnectIpDefault(
                request.request,
                &target_storage,
            );
            // The bound state must outlive the Session that references it.
            var configuration = netz.http3.connect_ip.ConfigurationState.init(
                self.server.allocator,
                .{},
            );
            defer configuration.deinit();
            try accepted.session.bindConfigurationState(&configuration);
            defer accepted.session.deinit();
            std.debug.print(
                "server accepted CONNECT-IP scope \"{s}\" protocol {d}\n",
                .{ accepted.scope.target, accepted.scope.ip_protocol.? },
            );

            var first = try accepted.session.receiveEventWithTimeout(
                .fromSeconds(5),
            );
            defer first.deinit(self.server.allocator);
            const address_request = switch (first) {
                .capsule => |capsule| capsule,
                .payload => return error.UnexpectedPayload,
            };
            var requests = try netz.http3.connect_ip.capsules
                .parseAddressRequest(address_request.value);
            const requested = (try requests.next()) orelse
                return error.MissingAddressRequest;
            std.debug.print(
                "server received ADDRESS_REQUEST id={d}\n",
                .{requested.request_id},
            );

            var second = try accepted.session.receiveEventWithTimeout(
                .fromSeconds(5),
            );
            defer second.deinit(self.server.allocator);
            const incoming = switch (second) {
                .payload => |payload| payload,
                .capsule => return error.UnexpectedCapsule,
            };
            if (!std.mem.eql(u8, incoming.payload, &client_packet)) {
                return error.PacketMismatch;
            }

            const assigned = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
                .request_id = request_id,
                .address = .{ .ipv4 = .{ 192, 0, 2, 11 } },
                .prefix_length = 32,
            }};
            var assignment_storage: [64]u8 = undefined;
            const assignment = try netz.http3.connect_ip.capsules
                .writeAddressAssignInto(&assignment_storage, &assigned);
            try accepted.session.sendCapsuleWithTimeout(
                assignment,
                .fromSeconds(5),
            );
            try accepted.session.sendWithTimeout(
                &server_packet,
                .fromSeconds(5),
            );
            try accepted.session.closeWrite();
            std.debug.print(
                "server assigned 192.0.2.11/32 and answered the IP packet\n",
                .{},
            );
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    // The vail client pins the test identity's key, so hostname and chain
    // verification stay on without a public CA.
    var client = try netz.http1.runtime.Client.connectVailTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        .{},
        .{ .server_verifier = .{
            .pinned_ecdsa_p256_public_key = public_key,
        } },
    );
    defer client.close();

    const template = try netz.http3.connect_ip.UriTemplate.compile(
        "https://localhost/.well-known/masque/ip/{target}/{ipproto}/",
    );
    var uri_storage: [256]u8 = undefined;
    var configuration = netz.http3.connect_ip.ConfigurationState.init(
        allocator,
        .{},
    );
    defer configuration.deinit();
    var session = try client.openConnectIpWithTimeout(
        template,
        .{ .target = "192.0.2.0/24", .ip_protocol = 6 },
        &.{},
        &uri_storage,
        .fromSeconds(5),
    );
    defer session.deinit();
    try session.bindConfigurationState(&configuration);

    const requested = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
        .request_id = request_id,
        .address = .{ .ipv4 = .{ 0, 0, 0, 0 } },
        .prefix_length = 32,
    }};
    var request_storage: [64]u8 = undefined;
    const address_request = try netz.http3.connect_ip.capsules
        .writeAddressRequestInto(&request_storage, &requested);
    try session.sendCapsuleWithTimeout(address_request, .fromSeconds(5));
    try session.sendWithTimeout(&client_packet, .fromSeconds(5));

    var first = try session.receiveEventWithTimeout(.fromSeconds(5));
    defer first.deinit(allocator);
    const assignment = switch (first) {
        .capsule => |capsule| capsule,
        .payload => return error.UnexpectedPayload,
    };
    var assignments = try netz.http3.connect_ip.capsules
        .parseAddressAssign(assignment.value);
    const assigned = (try assignments.next()) orelse
        return error.MissingAddressAssign;
    std.debug.print(
        "client received ADDRESS_ASSIGN id={d} (192.0.2.11/32)\n",
        .{assigned.request_id},
    );

    var second = try session.receiveEventWithTimeout(.fromSeconds(5));
    defer second.deinit(allocator);
    const incoming = switch (second) {
        .payload => |payload| payload,
        .capsule => return error.UnexpectedCapsule,
    };
    if (!std.mem.eql(u8, incoming.payload, &server_packet)) {
        return error.PacketMismatch;
    }
    std.debug.print(
        "client received the server IP packet ({d} bytes)\n",
        .{incoming.payload.len},
    );
    try session.closeWrite();

    server_task.await(io);
    if (server_state.err) |err| return err;
}
