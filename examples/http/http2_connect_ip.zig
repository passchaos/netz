//! RFC 9484 CONNECT-IP over TLS HTTP/2.
//!
//! CONNECT-IP requires an encrypted transport, so the example runs an H2
//! server with the test identity and pins its key on the client. One Extended
//! CONNECT association carries the configuration Capsules (ADDRESS_REQUEST and
//! ROUTE_ADVERTISEMENT) and one Context ID 0 IP packet in each direction. The
//! capsule session exposes both planes as one ordered event stream:
//! `receiveEventWithTimeout` returns either `.capsule` or `.payload`.
//!
//! The HTTP/3 variant (`run-http3-connect-ip`) keeps the same protocol model
//! but routes packets through QUIC DATAGRAMs instead of RFC 9297 Capsules.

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

const request_id: u62 = 11;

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

    const limits = netz.http2.runtime.Limits{
        .enable_connect_protocol = true,
        .max_frame_payload = 4096,
        .max_body_bytes = 128 * 1024,
    };
    var server = try netz.http2.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
            },
            .limits = limits,
        },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/2 TLS CONNECT-IP server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http2.runtime.TlsServer,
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
                request,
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
                "server accepted CONNECT-IP scope \"{s}\"\n",
                .{accepted.scope.target},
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
            if (configuration.peerRequestCount() != 1) {
                return error.MissingAddressRequest;
            }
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

            const routes = [_]netz.http3.connect_ip.capsules.Route{.{
                .ipv4 = .{
                    .start = .{ 0, 0, 0, 0 },
                    .end = .{ 255, 255, 255, 255 },
                },
            }};
            var route_storage: [64]u8 = undefined;
            const route = try netz.http3.connect_ip.capsules
                .writeRouteAdvertisementInto(&route_storage, &routes);
            try accepted.session.sendCapsuleWithTimeout(
                route,
                .fromSeconds(5),
            );
            if (configuration.sentAdvertisedRoutes().len != 1) {
                return error.MissingRouteAdvertisement;
            }
            try accepted.session.sendWithTimeout(
                &server_packet,
                .fromSeconds(5),
            );
            try accepted.session.closeWrite();
            std.debug.print(
                "server advertised 0.0.0.0/0 and answered the IP packet\n",
                .{},
            );
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    // The local server uses the test identity; pin its key so the client
    // performs real certificate verification without a public CA.
    var client = try netz.http2.runtime.Client.connectTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        limits,
        .{ .server_verifier = .{
            .pinned_ecdsa_p256_public_key = public_key,
        } },
    );
    defer client.close();

    const template = try netz.http3.connect_ip.UriTemplate.compile(
        "https://localhost/.well-known/masque/ip/{target}/{ipproto}/",
    );
    // The bound state must outlive the Session that references it.
    var configuration = netz.http3.connect_ip.ConfigurationState.init(
        allocator,
        .{},
    );
    defer configuration.deinit();
    var path_storage: [256]u8 = undefined;
    var session = try client.openConnectIpWithTimeout(
        template,
        .{},
        &.{},
        &path_storage,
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
    if (configuration.localRequestCount() != 1) {
        return error.MissingAddressRequest;
    }
    try session.sendWithTimeout(&client_packet, .fromSeconds(5));

    var first = try session.receiveEventWithTimeout(.fromSeconds(5));
    defer first.deinit(allocator);
    const route = switch (first) {
        .capsule => |capsule| capsule,
        .payload => return error.UnexpectedPayload,
    };
    var routes = try netz.http3.connect_ip.capsules
        .parseRouteAdvertisement(route.value);
    const advertised = (try routes.next()) orelse
        return error.MissingRouteAdvertisement;
    if (configuration.advertisedRoutes().len != 1) {
        return error.MissingRouteAdvertisement;
    }
    std.debug.print(
        "client received ROUTE_ADVERTISEMENT (IP version {d})\n",
        .{advertised.version()},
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
