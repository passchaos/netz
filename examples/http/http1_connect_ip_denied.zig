//! HTTP/1.1 CONNECT-IP policy denial and transport abort over TLS.
//!
//! CONNECT-IP requires an encrypted transport, so the H1.1 Upgrade mapping
//! runs over TLS with a vail client that pins the test identity's key. A
//! non-101 response fails the upgrade after the peer already left HTTP: the
//! blocking helper reports `error.InvalidResponse` and aborts the byte stream,
//! so the client must open a new connection for subsequent requests. This
//! example rejects one CONNECT-IP scope, then reconnects for a normal GET.

const std = @import("std");
const netz = @import("netz");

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
        "HTTP/1.1 TLS CONNECT-IP policy server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http1.runtime.TlsServer,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            // First connection: reject the CONNECT-IP upgrade.
            {
                var connection = try self.server.accept();
                defer connection.close();
                var request = try connection.readConnectIpRequestWithTimeout(
                    .fromSeconds(5),
                );
                defer request.deinit(self.allocator);
                std.debug.print(
                    "server rejected upgrade target {s}\n",
                    .{request.request.target},
                );
                try connection.writeResponse(.{
                    .status = 403,
                    .body = "denied by policy",
                    .request_method = .GET,
                });
            }

            // Second connection: the client reconnects for a normal request.
            {
                var connection = try self.server.accept();
                defer connection.close();
                var request = try connection.readRequest(.{});
                defer request.deinit(self.allocator);
                try connection.writeResponse(.{
                    .status = 200,
                    .body = "after rejection",
                    .request_method = request.request.method,
                });
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    // The vail client pins the test identity's key, so hostname and chain
    // verification stay on without a public CA.
    const tls_options: netz.http1.runtime.VailTlsClientOptions = .{
        .server_verifier = .{
            .pinned_ecdsa_p256_public_key = public_key,
        },
    };
    var client = try netz.http1.runtime.Client.connectVailTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        .{},
        tls_options,
    );
    defer client.close();

    var uri_storage: [256]u8 = undefined;
    const denied = client.openConnectIpDefaultWithTimeout(
        .{ .target = "192.0.2.0/24", .ip_protocol = 6 },
        "localhost",
        &uri_storage,
        .fromSeconds(5),
    );
    if (denied) |session| {
        var value = session;
        value.deinit();
        return error.UnexpectedAccept;
    } else |err| switch (err) {
        error.InvalidResponse => {},
        else => return err,
    }
    std.debug.print(
        "client observed InvalidResponse; the H1 TLS transport was aborted\n",
        .{},
    );

    // The failed upgrade consumed the TLS connection; use a new one. The vail
    // connect derives the authority, so the GET needs no explicit Host.
    var reconnected = try netz.http1.runtime.Client.connectVailTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        .{},
        tls_options,
    );
    defer reconnected.close();
    var response = try reconnected.request(.{ .target = "/after" });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.response.body, "after rejection")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "HTTP/1.1 CONNECT-IP policy ok: rejected, reconnected, body=\"{s}\"\n",
        .{response.response.body},
    );
}
