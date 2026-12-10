//! HTTP/2 TLS CONNECT-IP policy denial and connection reuse.
//!
//! The proxy rejects one scope with an Extended CONNECT response body and
//! accepts a second scope on the same h2 connection. The blocking client
//! helper reports `error.InvalidStatus` for the denied association and leaves
//! the connection usable for the next request.

const std = @import("std");
const netz = @import("netz");

const client_packet = [_]u8{
    0x45, 0x00, 0x00, 0x14, // IPv4, IHL 5, total length 20
    0x00, 0x00, 0x00, 0x00, // identification, flags/fragment
    0x40, 0x11, 0x00, 0x00, // TTL 64, UDP, checksum
    192, 0, 2, 61, // source 192.0.2.61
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

const request_id: u62 = 61;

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

    const limits: netz.http2.runtime.Limits = .{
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
        "HTTP/2 TLS CONNECT-IP policy server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http2.runtime.TlsServer,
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
                var request = try connection.readConnectIpRequestWithTimeout(
                    .fromSeconds(5),
                );
                defer request.deinit(self.allocator);
                var scope_storage: [128]u8 = undefined;
                const scope = try netz.http3.connect_ip.parseDefaultPath(
                    request.path,
                    &scope_storage,
                );
                if (std.mem.eql(u8, scope.target, "denied.example")) {
                    try connection.rejectExtendedConnectWithBody(
                        request.stream_id,
                        403,
                        &.{},
                        "denied by policy",
                        &.{},
                    );
                    std.debug.print(
                        "server denied scope {s}\n",
                        .{scope.target},
                    );
                    continue;
                }

                var accepted = try connection.acceptConnectIpDefault(
                    request,
                    &scope_storage,
                );
                defer accepted.session.deinit();

                var first = try accepted.session.receiveEventWithTimeout(
                    .fromSeconds(5),
                );
                defer first.deinit(self.allocator);
                const address_request = switch (first) {
                    .capsule => |capsule| capsule,
                    .payload => return error.UnexpectedPayload,
                };
                var requests = try netz.http3.connect_ip.capsules
                    .parseAddressRequest(address_request.value);
                const requested = (try requests.next()) orelse
                    return error.MissingAddressRequest;
                if (requested.request_id != request_id) {
                    return error.UnexpectedAddressRequest;
                }

                var second = try accepted.session.receiveEventWithTimeout(
                    .fromSeconds(5),
                );
                defer second.deinit(self.allocator);
                const incoming = switch (second) {
                    .payload => |payload| payload,
                    .capsule => return error.UnexpectedCapsule,
                };
                if (!std.mem.eql(u8, incoming.payload, &client_packet)) {
                    return error.PacketMismatch;
                }

                const assigned = [_]netz.http3.connect_ip.capsules.AddressPrefix{.{
                    .request_id = request_id,
                    .address = .{ .ipv4 = .{ 192, 0, 2, 61 } },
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
                    "server accepted scope {s} and answered the IP packet\n",
                    .{scope.target},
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
    var path_storage: [256]u8 = undefined;

    const denied = client.openConnectIpWithTimeout(
        template,
        .{ .target = "denied.example" },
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

    var session = try client.openConnectIpWithTimeout(
        template,
        .{ .target = "allowed.example" },
        &.{},
        &path_storage,
        .fromSeconds(5),
    );
    defer session.deinit();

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
    if (assigned.request_id != request_id) {
        return error.UnexpectedAddressAssign;
    }

    var second = try session.receiveEventWithTimeout(.fromSeconds(5));
    defer second.deinit(allocator);
    const incoming = switch (second) {
        .payload => |payload| payload,
        .capsule => return error.UnexpectedCapsule,
    };
    if (!std.mem.eql(u8, incoming.payload, &server_packet)) {
        return error.PacketMismatch;
    }
    try session.closeWrite();
    const closed = session.receiveEventWithTimeout(.fromSeconds(5));
    if (closed) |event| {
        var value = event;
        value.deinit(allocator);
        return error.UnexpectedEvent;
    } else |err| switch (err) {
        error.ConnectDatagramAssociationClosed, error.ConnectionClosed => {},
        else => return err,
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "HTTP/2 CONNECT-IP policy ok: denied then ASSIGN id={d}, packet={d} bytes\n",
        .{ assigned.request_id, incoming.payload.len },
    );
}
