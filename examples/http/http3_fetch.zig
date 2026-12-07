const std = @import("std");
const netz = @import("netz");

const default_uri = "https://robotics.bytedance.com/";
const max_attempts = 5;
const attempt_timeout = std.Io.Duration.fromSeconds(8);

/// Diagnostic group selection for public peers with limited key-exchange
/// support. `.default` leaves the library's production preference unchanged.
const KeyExchange = enum { default, x25519, hybrid, mixed, classic };

const DiscoveredTarget = struct {
    allocator: std.mem.Allocator,
    alpn: []u8,
    connect_host: []u8,
    origin_host: []u8,
    port: u16,
    max_age: ?u64,

    fn deinit(self: *DiscoveredTarget) void {
        self.allocator.free(self.alpn);
        self.allocator.free(self.connect_host);
        self.allocator.free(self.origin_host);
        self.* = undefined;
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next(); // executable name
    var uri_text: []const u8 = default_uri;
    var method: []const u8 = "GET";
    var verify_server = true;
    var discover = false;
    var manual_alt_svc: ?[]const u8 = null;
    var expected_status: ?u16 = null;
    var min_body_bytes: ?usize = null;
    var key_exchange: KeyExchange = .default;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--verify")) {
            verify_server = true;
        } else if (std.mem.eql(u8, arg, "--no-verify")) {
            // Only for controlled test peers with self-signed certificates.
            verify_server = false;
        } else if (std.mem.eql(u8, arg, "--discover")) {
            discover = true;
        } else if (std.mem.eql(u8, arg, "--head")) {
            method = "HEAD";
        } else if (std.mem.startsWith(u8, arg, "--method=")) {
            method = arg["--method=".len..];
        } else if (std.mem.startsWith(u8, arg, "--alt-svc=")) {
            manual_alt_svc = arg["--alt-svc=".len..];
        } else if (std.mem.startsWith(u8, arg, "--key-exchange=")) {
            key_exchange = std.meta.stringToEnum(
                KeyExchange,
                arg["--key-exchange=".len..],
            ) orelse return error.InvalidArgument;
        } else if (std.mem.startsWith(u8, arg, "--expect-status=")) {
            expected_status = try std.fmt.parseInt(
                u16,
                arg["--expect-status=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--min-body-bytes=")) {
            min_body_bytes = try std.fmt.parseInt(
                usize,
                arg["--min-body-bytes=".len..],
                10,
            );
        } else {
            uri_text = arg;
        }
    }
    const uri = try std.Uri.parse(uri_text);

    var discovered: ?DiscoveredTarget = null;
    defer if (discovered) |*target| target.deinit();
    if (manual_alt_svc) |field_value| {
        discovered = try manualAltSvcTarget(allocator, uri, field_value);
    } else if (discover) {
        discovered = discoverAltSvc(allocator, io, uri_text, uri, init.minimal.environ) catch |err| skipped: {
            std.debug.print("Alt-Svc discovery skipped: {s}\n", .{@errorName(err)});
            break :skipped null;
        };
    }

    // Verify the server with the platform roots by default, matching the
    // unified HTTP client. `--no-verify` is only for controlled test peers;
    // `--verify` remains accepted as an explicit no-op for older scripts.
    var response = try fetchWithRetries(allocator, io, uri, method, verify_server, if (discovered) |*target| target else null, key_exchange, init.minimal.environ);
    defer response.deinit(allocator);
    if (expected_status) |expected| {
        if (response.response.status != expected) return error.UnexpectedStatus;
    }
    if (min_body_bytes) |minimum| {
        if (response.response.body.len < minimum) {
            return error.ResponseBodyTooShort;
        }
    }

    std.debug.print("HTTP/3 {s} -> {d}\n", .{ uri_text, response.response.status });
    for (response.response.headers) |header| {
        std.debug.print("{s}: {s}\n", .{ header.name, header.value });
    }
    const body = response.response.body;
    const preview_len = @min(body.len, 256);
    std.debug.print("body-bytes: {d}\n", .{body.len});
    if (preview_len != 0) {
        std.debug.print("body-preview:\n{s}\n", .{body[0..preview_len]});
    }
}

fn manualAltSvcTarget(
    allocator: std.mem.Allocator,
    uri: std.Uri,
    field_value: []const u8,
) !DiscoveredTarget {
    var endpoint = try netz.http3.runtime.uriEndpoint(allocator, uri);
    defer endpoint.deinit();
    const alt = (try netz.http3.firstHttp3AltSvc(field_value)) orelse
        return error.InvalidHeader;
    const target = try netz.http3.altSvcTarget(
        endpoint.tls_host,
        alt,
        endpoint.port,
    );
    std.debug.print(
        "Alt-Svc override: {s} authority={s} -> {s}:{d} ma={?d}\n",
        .{ target.alpn, alt.authority, target.connect_host, target.port, target.max_age },
    );
    return try ownedTargetFromAltSvc(allocator, target);
}

fn ownedTargetFromAltSvc(
    allocator: std.mem.Allocator,
    target: netz.http3.AltSvcTarget,
) !DiscoveredTarget {
    const alpn = try allocator.dupe(u8, target.alpn);
    errdefer allocator.free(alpn);
    const connect_host = try allocator.dupe(u8, target.connect_host);
    errdefer allocator.free(connect_host);
    const origin_host = try allocator.dupe(u8, target.origin_host);
    errdefer allocator.free(origin_host);
    return .{
        .allocator = allocator,
        .alpn = alpn,
        .connect_host = connect_host,
        .origin_host = origin_host,
        .port = target.port,
        .max_age = target.max_age,
    };
}

fn fetchWithRetries(
    allocator: std.mem.Allocator,
    io: std.Io,
    uri: std.Uri,
    method: []const u8,
    verify_server: bool,
    discovered: ?*const DiscoveredTarget,
    key_exchange: KeyExchange,
    environ: std.process.Environ,
) !netz.http3.runtime.OwnedHandshakeResponse {
    var attempt: usize = 0;
    var last_err: ?anyerror = null;
    var active_key_exchange = key_exchange;
    while (attempt < max_attempts) : (attempt += 1) {
        return fetchOnce(
            allocator,
            io,
            uri,
            method,
            verify_server,
            discovered,
            active_key_exchange,
            environ,
        ) catch |err| {
            last_err = err;
            std.debug.print(
                "HTTP/3 fetch attempt {d}/{d} failed: {s}\n",
                .{ attempt + 1, max_attempts, @errorName(err) },
            );
            // Public peers with limited hybrid key-share support can time out
            // on the production default. Retry the remaining attempts with
            // the universally supported X25519 group; an explicit
            // --key-exchange selection is never overridden.
            if (active_key_exchange == .default) {
                active_key_exchange = .x25519;
                std.debug.print(
                    "HTTP/3 fetch falling back to x25519-only key shares after attempt {d}\n",
                    .{attempt + 1},
                );
            }
            continue;
        };
    }
    return last_err orelse error.Unexpected;
}

fn fetchOnce(
    allocator: std.mem.Allocator,
    io: std.Io,
    uri: std.Uri,
    method: []const u8,
    verify_server: bool,
    discovered: ?*const DiscoveredTarget,
    key_exchange: KeyExchange,
    environ: std.process.Environ,
) !netz.http3.runtime.OwnedHandshakeResponse {
    var original_dcid: [8]u8 = undefined;
    var local_cid: [8]u8 = undefined;
    try std.Io.randomSecure(io, &original_dcid);
    try std.Io.randomSecure(io, &local_cid);

    const native_environ: ?std.process.Environ = if (verify_server) environ else null;

    var handshake_options: netz.quic.handshake.ClientOptions = .{
        .original_destination_connection_id = &original_dcid,
        .local_connection_id = &local_cid,
        .max_crypto_buffer = 64 * 1024,
        .handshake_recovery = .{
            .initial_pto_ms = 750,
            .max_pto_ms = 6000,
            .max_retries = 5,
            .max_duration_ms = 30_000,
        },
        .system_environ = native_environ,
    };
    switch (key_exchange) {
        .default => {},
        .x25519 => handshake_options.key_exchange_groups = &.{.x25519},
        .hybrid => handshake_options.key_exchange_groups = &.{.x25519_mlkem768},
        .mixed => handshake_options.key_exchange_groups = &.{
            .x25519_mlkem768,
            .x25519,
        },
        .classic => handshake_options.key_exchange_groups = &.{
            .x25519,
            .secp256r1,
            .secp384r1,
        },
    }

    if (discovered) |target| {
        return try netz.http3.runtime.HandshakeClient.requestUriAltSvcWithTimeout(
            allocator,
            io,
            .{ .ip4 = .unspecified(0) },
            uri,
            .{
                .alpn = target.alpn,
                .connect_host = target.connect_host,
                .origin_host = target.origin_host,
                .port = target.port,
                .max_age = target.max_age,
            },
            .{ .method = method },
            .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
            .{
                .handshake = handshake_options,
                .session = .{ .max_stream_buffer = 512 * 1024 },
            },
            attempt_timeout,
        );
    }

    return try netz.http3.runtime.HandshakeClient.requestUriWithTimeout(
        allocator,
        io,
        .{ .ip4 = .unspecified(0) },
        uri,
        .{ .method = method },
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        .{
            .handshake = handshake_options,
            .session = .{ .max_stream_buffer = 512 * 1024 },
        },
        attempt_timeout,
    );
}

fn discoverAltSvc(
    allocator: std.mem.Allocator,
    io: std.Io,
    uri_text: []const u8,
    uri: std.Uri,
    environ: std.process.Environ,
) !?DiscoveredTarget {
    _ = uri_text;
    var endpoint = try netz.http3.runtime.uriEndpoint(allocator, uri);
    defer endpoint.deinit();

    // Prefer an HTTP/3 HEAD probe for the example's discovery mode. The direct
    // H3 path already has bounded handshake recovery, while the simple HTTP/1
    // runtime exposes raw blocking TCP/TLS operations and can hang when one
    // resolved address blackholes. If this probe fails, main treats discovery
    // as best-effort and falls back to the normal request path.
    var response = try fetchWithRetries(allocator, io, uri, "HEAD", false, null, .default, environ);
    defer response.deinit(allocator);

    const alt = (try netz.http3.firstHttp3AltSvcHeader(response.response.headers)) orelse {
        std.debug.print("Alt-Svc: no HTTP/3 endpoint advertised\n", .{});
        return null;
    };
    const target = try netz.http3.altSvcTarget(endpoint.tls_host, alt, endpoint.port);
    std.debug.print(
        "Alt-Svc: {s} authority={s} -> {s}:{d} ma={?d}\n",
        .{ target.alpn, alt.authority, target.connect_host, target.port, target.max_age },
    );
    return try ownedTargetFromAltSvc(allocator, target);
}
