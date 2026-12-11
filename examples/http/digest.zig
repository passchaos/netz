//! RFC 9530 Content-Digest generation and verification.
//!
//! The same digest field and `verifyContentDigest` call are transport
//! independent: one HTTP/1.1 server, one h2c server and one HTTP/3 server send
//! the computed field, and the clients verify every response. The HTTP/1.1
//! `/tampered` endpoint advertises a digest for different bytes, so
//! verification fails with `error.DigestMismatch` instead of accepting the
//! body.

const std = @import("std");
const netz = @import("netz");

const body = "netz verifies RFC 9530 content digests before trusting a body.";
const tampered_digest_source = "these bytes never reach the client";

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    // Both digests are computed once and reused for every served request.
    const computed = try netz.http.digest.compute(body, .{});
    var good_storage: [netz.http.digest.max_value_bytes]u8 = undefined;
    const good_digest = try computed.writeInto(&good_storage);
    const wrong_computed = try netz.http.digest.compute(
        tampered_digest_source,
        .{},
    );
    var wrong_storage: [netz.http.digest.max_value_bytes]u8 = undefined;
    const wrong_digest = try wrong_computed.writeInto(&wrong_storage);

    // HTTP/3 uses the deterministic test identity; the client pins its key.
    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 64 * 1024 },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP digest server listening on http://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http1.runtime.Server,
        allocator: std.mem.Allocator,
        good_digest: []const u8,
        wrong_digest: []const u8,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            // The client may keep the connection alive across both requests,
            // so serve requests per connection until both endpoints are done.
            var served: usize = 0;
            while (served < 2) {
                var connection = try self.server.accept();
                defer connection.close();
                while (served < 2) {
                    var request = connection.readRequest(.{}) catch break;
                    defer request.deinit(self.allocator);
                    const tampered = std.mem.eql(
                        u8,
                        request.request.target,
                        "/tampered",
                    );
                    try connection.writeResponse(.{
                        .headers = &.{.{
                            .name = "content-digest",
                            .value = if (tampered)
                                self.wrong_digest
                            else
                                self.good_digest,
                        }},
                        .body = body,
                        .request_method = request.request.method,
                    });
                    served += 1;
                }
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
        .good_digest = good_digest,
        .wrong_digest = wrong_digest,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var h2_server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_frame_payload = 4096, .max_body_bytes = 64 * 1024 },
    );
    defer h2_server.deinit();
    std.debug.print(
        "HTTP/2 digest server listening on http://127.0.0.1:{d}\n",
        .{h2_server.address().ip4.port},
    );

    const H2Task = struct {
        server: *netz.http2.runtime.Server,
        allocator: std.mem.Allocator,
        good_digest: []const u8,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept();
            defer connection.close();
            var request = try connection.readRequestWithTimeout(
                .fromSeconds(5),
            );
            defer request.deinit(self.allocator);
            try connection.writeResponse(request.stream_id, .{
                .headers = &.{.{
                    .name = "content-digest",
                    .value = self.good_digest,
                }},
                .body = body,
                .request_method = request.method,
            });
        }
    };
    var h2_state = H2Task{
        .server = &h2_server,
        .allocator = allocator,
        .good_digest = good_digest,
    };
    var h2_task = io.async(H2Task.run, .{&h2_state});
    defer h2_task.cancel(io);

    const h3_server_cid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4 };
    var h3_server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{
            .handshake = .{
                .local_connection_id = &h3_server_cid,
                .identity = .{
                    .certificate_chain = &.{&certificate_der},
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0xd5} ** 32,
                .x25519_secret_key = [_]u8{0xd6} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer h3_server.deinit();
    std.debug.print(
        "HTTP/3 digest server listening on https://127.0.0.1:{d}\n",
        .{h3_server.address().ip4.port},
    );

    const H3Task = struct {
        server: *netz.http3.runtime.HandshakeServer,
        good_digest: []const u8,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            var request = try session.receiveRequest();
            defer request.deinit(
                session.established.connection.endpoint.allocator,
            );
            try session.sendResponse(request.stream_id, .{
                .status = 200,
                .headers = &.{.{
                    .name = "content-digest",
                    .value = self.good_digest,
                }},
                .body = body,
            });
        }
    };
    var h3_state = H3Task{
        .server = &h3_server,
        .good_digest = good_digest,
    };
    var h3_task = io.async(H3Task.run, .{&h3_state});
    defer h3_task.cancel(io);

    var client = try netz.http.Client.init(allocator, io, .{});
    defer client.deinit();

    const verified_uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/verified",
        .{server.address().ip4.port},
    );
    defer allocator.free(verified_uri);
    var verified = try client.requestUriWithTimeout(
        verified_uri,
        .{},
        .fromSeconds(10),
    );
    defer verified.deinit();
    const result = try verified.verifyContentDigest(.{});
    if (result != .sha256_and_sha512) return error.UnexpectedDigestResult;
    std.debug.print(
        "client verified {s} over {d} bytes\n",
        .{ @tagName(result), body.len },
    );

    const tampered_uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/tampered",
        .{server.address().ip4.port},
    );
    defer allocator.free(tampered_uri);
    var tampered = try client.requestUriWithTimeout(
        tampered_uri,
        .{},
        .fromSeconds(10),
    );
    defer tampered.deinit();
    const tampered_result = tampered.verifyContentDigest(.{});
    if (tampered_result) |_| return error.UnexpectedDigestAccept else |err| switch (err) {
        error.DigestMismatch => {},
        else => return err,
    }

    // The same unified response API verifies the h2c server's field.
    var h2_client = try netz.http.Client.init(allocator, io, .{
        .cleartext_protocol = .http2_prior_knowledge,
    });
    defer h2_client.deinit();
    const h2_uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/verified-h2",
        .{h2_server.address().ip4.port},
    );
    defer allocator.free(h2_uri);
    var h2_response = try h2_client.requestUriWithTimeout(
        h2_uri,
        .{},
        .fromSeconds(10),
    );
    defer h2_response.deinit();
    const h2_result = try h2_response.verifyContentDigest(.{});
    if (h2_result != .sha256_and_sha512) return error.UnexpectedDigestResult;

    // The raw HTTP/3 response exposes the same verification method.
    const original_dcid = [_]u8{ 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8 };
    const client_cid = [_]u8{ 0xe9, 0xea, 0xeb, 0xec };
    const h3_uri_text = try std.fmt.allocPrint(
        allocator,
        "https://127.0.0.1:{d}/verified-h3",
        .{h3_server.address().ip4.port},
    );
    defer allocator.free(h3_uri_text);
    const h3_uri = try std.Uri.parse(h3_uri_text);
    var h3_response = try netz.http3.runtime.HandshakeClient.requestUri(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        h3_uri,
        .{},
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{
            .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0xed} ** 32,
                .x25519_secret_key = [_]u8{0xee} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer h3_response.deinit(allocator);
    const h3_result = try h3_response.verifyContentDigest(.{});
    if (h3_result != .sha256_and_sha512) return error.UnexpectedDigestResult;

    server_task.await(io);
    h2_task.await(io);
    h3_task.await(io);
    if (server_state.err) |err| return err;
    if (h2_state.err) |err| return err;
    if (h3_state.err) |err| return err;
    std.debug.print(
        "HTTP digest ok: verified {s} over HTTP/1.1, HTTP/2 and HTTP/3, rejected the tampered body\n",
        .{@tagName(result)},
    );
}
