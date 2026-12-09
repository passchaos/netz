//! Public unified HTTP client types and ALPN policy.

const std = @import("std");
const http1 = @import("../../http1/mod.zig");
const http1_runtime = @import("../../http1/runtime.zig");
const http2 = @import("../../http2/mod.zig");
const http2_runtime = @import("../../http2/runtime.zig");
const http3 = @import("../../http3/mod.zig");
const http3_runtime = @import("../../http3/runtime.zig");
const quic = @import("../../quic/mod.zig");
const content_digest = @import("../digest.zig");
const content_coding = @import("../content_coding.zig");
const tls_stream = @import("../../tls/mod.zig").stream;
const uri_redirect = @import("../../http1/runtime/redirect.zig");
const address_resolver = @import("../../internal/address_resolver.zig");
const tcp_connect = @import("../../internal/tcp_connect.zig");
const proxy_socks5 = @import("../../proxy/socks5.zig");

pub const Protocol = enum {
    http1,
    http2,
    http3,
};

pub const NegotiatedProtocol = enum {
    http1,
    http2,
    http3,
};

pub const ProtocolPolicy = enum {
    /// Offer H2 before H1 in the TCP TLS ALPN list.
    prefer_http2,
    http1_only,
    http2_only,
    /// Establish QUIC/TLS directly for HTTPS URIs using `Options.http3`.
    http3_only,
    /// Try authenticated QUIC first, then negotiate H2/H1 over TCP.
    prefer_http3,

    pub fn attemptsHttp3(self: ProtocolPolicy) bool {
        return self == .prefer_http3 or self == .http3_only;
    }
};

pub const Http3ConnectOptions = struct {
    /// H3 feasibility budget before TCP fallback under `prefer_http3`.
    /// At most half the remaining caller connection deadline is used.
    /// `http3_only` uses the ordinary connection/handshake budgets instead.
    preference_timeout: std.Io.Duration = .fromMilliseconds(250),
    /// Null selects an ephemeral wildcard bind in each resolved peer family.
    local_address: ?std.Io.net.IpAddress = null,
    limits: http3_runtime.Limits = .{},
    /// QUIC address racing is separate from TCP's connection policy. The
    /// owning wrapper applies this to the native URI connector.
    address_connect_policy: AddressConnectPolicy = .{ .happy_eyeballs = .{} },
    /// Empty connection IDs are securely generated for each connection.
    /// URI identity/SNI remains bound to the requested origin.
    handshake: http3_runtime.HandshakeClientOptions = .{
        .handshake = .{
            .original_destination_connection_id = &.{},
            .local_connection_id = &.{},
        },
    },

    /// Native QUIC/TLS handshake options (ALPN, connection IDs, trust,
    /// resumption). Flat accessor for the `handshake.handshake` field.
    pub fn nativeHandshake(
        self: *Http3ConnectOptions,
    ) *quic.handshake.ClientOptions {
        return &self.handshake.handshake;
    }

    /// HTTP/3 session and 1-RTT limits (body budget, stream buffers,
    /// informational responses). Flat accessor for `handshake.session`.
    pub fn sessionOptions(
        self: *Http3ConnectOptions,
    ) *http3_runtime.HandshakeSessionOptions {
        return &self.handshake.session;
    }

    /// 1-RTT application packet size. The endpoint limit is a socket/receive
    /// cap, so it must be at least this large.
    pub fn applicationDatagramSize(self: *const Http3ConnectOptions) usize {
        return self.handshake.handshake
            .initial_one_rtt_config.max_datagram_size;
    }

    /// Set the 1-RTT application packet size and raise the endpoint socket cap
    /// to match. With DPLPMTUD enabled this also caps the probe ceiling, so
    /// the connection never grows past the caller's size. Sizes at or below
    /// the QUIC minimum disable active probing. Lowering the application size
    /// does not lower the cap.
    pub fn setApplicationDatagramSize(
        self: *Http3ConnectOptions,
        size: usize,
    ) void {
        const one_rtt = &self.handshake.handshake.initial_one_rtt_config;
        one_rtt.max_datagram_size = size;
        one_rtt.pmtud_max_probe_size = size;
        if (size <= quic.pmtu.min_udp_payload_size) {
            one_rtt.enable_pmtud = false;
        }
        if (self.limits.quic.max_datagram_size < size) {
            self.limits.quic.max_datagram_size = size;
        }
    }
};

pub const CleartextProtocol = enum {
    http1,
    http2_prior_knowledge,
};

pub const AddressResolver = address_resolver.Resolver;
pub const AddressConnectPolicy = tcp_connect.AddressConnectPolicy;
pub const HappyEyeballsOptions = tcp_connect.HappyEyeballsOptions;
pub const Socks5Options = proxy_socks5.Options;

pub const Socks5Proxy = struct {
    host: []const u8,
    port: u16 = 1080,
    options: Socks5Options = .{},
};

/// One cleartext HTTP/1.1 forward proxy. Cleartext HTTP targets use
/// absolute-form requests; HTTPS targets use CONNECT before origin TLS.
pub const HttpProxyOptions = struct {
    address_resolver: ?AddressResolver = null,
    address_connect_policy: ?AddressConnectPolicy = null,
    connect_timeout: ?std.Io.Duration = null,
};

pub const HttpProxy = struct {
    /// `http://host[:port]`; query, fragment and non-root paths are rejected.
    uri: []const u8,
    /// Sent only to the proxy, never to the origin.
    headers: []const Header = &.{},
    options: HttpProxyOptions = .{},
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
    never_indexed: bool = false,
};

/// Optional explicit reset for a body that can be reproduced on another
/// request attempt. Called only after the previous attempt has stopped reading.
pub const ReaderReplay = struct {
    context: ?*anyopaque = null,
    rewind: *const fn (?*anyopaque, *std.Io.Reader) std.Io.Reader.Error!void,
};

pub const ReaderBody = struct {
    reader: *std.Io.Reader,
    /// Exact body size when known. HTTP/1 uses fixed framing when present and
    /// chunked framing otherwise; HTTP/2 adds Content-Length when present.
    length: ?usize = null,
    /// Without a reset callback, the Reader is single-pass and automatic
    /// retries/fallback/redirect replay are disabled even for idempotent methods.
    replay: ?ReaderReplay = null,
};

pub const BodySource = union(enum) {
    slice: []const u8,
    reader: ReaderBody,

    pub fn contentLength(self: BodySource) ?usize {
        return switch (self) {
            .slice => |bytes| bytes.len,
            .reader => |body| body.length,
        };
    }

    pub fn isReplayable(self: BodySource) bool {
        return switch (self) {
            .slice => true,
            .reader => |body| body.replay != null,
        };
    }

    /// Prepare a fresh attempt without ever replaying an exhausted Reader.
    pub fn prepareReplay(self: BodySource) std.Io.Reader.Error!bool {
        switch (self) {
            .slice => return true,
            .reader => |body| {
                const replay = body.replay orelse return false;
                try replay.rewind(replay.context, body.reader);
                return true;
            },
        }
    }
};

/// Manual duplex-streaming body declaration for `Connection.startRequest`.
pub const BodyLength = union(enum) {
    /// No length is known; HTTP/1 uses chunked framing and HTTP/2 omits
    /// Content-Length.
    unknown,
    exact: usize,
};

pub const RequestOptions = struct {
    method: []const u8 = "GET",
    headers: []const Header = &.{},
    body: []const u8 = &.{},
    /// Streaming body source. When set, it takes precedence over `body`.
    /// HTTP/1, HTTP/2, and HTTP/3 pool requests stream reader-backed bodies;
    /// the declared length controls fixed framing or Content-Length.
    body_source: ?BodySource = null,
    /// Declared length for a manually written duplex body. When set, it
    /// overrides the length implied by `body` or `body_source`; the caller
    /// writes the bytes through `RequestHandle`.
    body_length: ?BodyLength = null,
    trailers: []const Header = &.{},
    /// Permit an explicitly configured HTTP/3 pool to use 0-RTT for this
    /// request. HTTP/1, HTTP/2, and reused HTTP/3 connections ignore it.
    allow_early_data: bool = true,

    pub fn bodySource(self: RequestOptions) BodySource {
        return self.body_source orelse .{ .slice = self.body };
    }

    /// Manual streaming declarations override the source's inferred length.
    pub fn bodyLength(self: RequestOptions) ?usize {
        if (self.body_length) |length| return switch (length) {
            .unknown => null,
            .exact => |exact| exact,
        };
        return self.bodySource().contentLength();
    }
};

pub const RedirectOptions = struct {
    policy: uri_redirect.Policy = .{},
};

pub const Options = struct {
    /// Source IP/port for newly opened TCP sockets (and UDP in unified HTTP).
    /// Null leaves source selection to the OS. Requires Netz's zio backend.
    local_address: ?std.Io.net.IpAddress = null,
    /// Constrain the socket's network interface independently of source IP.
    /// Names are borrowed; unsupported platforms/backends fail explicitly.
    network_interface: ?tcp_connect.NetworkInterface = null,

    protocol_policy: ProtocolPolicy = .prefer_http2,
    cleartext_protocol: CleartextProtocol = .http1,
    /// Permit an authenticated HTTPS peer that omits ALPN to use HTTP/1.1.
    /// This is ignored by `.http2_only`.
    allow_http1_without_alpn: bool = true,
    connect_timeout: ?std.Io.Duration = null,
    /// Optional resolver shared by standalone and pooled TCP connections.
    /// Literal IP URI hosts bypass it. Returned addresses are attempted under
    /// one connect deadline while TLS identity remains bound to the URI host.
    address_resolver: ?AddressResolver = null,
    /// Explicit multi-address connection strategy. `.ordered` preserves the
    /// resolver's exact sequential fallback; `.happy_eyeballs` stable-
    /// interleaves address families and races them with a bounded stagger.
    address_connect_policy: AddressConnectPolicy = .ordered,
    /// Route every origin through SOCKS5 with proxy-side destination DNS.
    /// TCP protocols use CONNECT; direct and pooled HTTP/3 use UDP ASSOCIATE.
    /// One Client or Pool has one fixed proxy route; each independent origin
    /// connection retains its own SOCKS control lifetime.
    socks5_proxy: ?Socks5Proxy = null,
    /// Route every origin through one cleartext HTTP/1.1 proxy. Cleartext HTTP
    /// uses absolute-form requests; HTTPS uses CONNECT and keeps origin TLS
    /// identity/SNI. Mutually exclusive with `socks5_proxy`; an HTTP/3 pool is
    /// rejected while this is set.
    http_proxy: ?HttpProxy = null,
    tcp_nodelay: bool = true,
    http1_limits: http1_runtime.Limits = .{},
    http2_limits: http2_runtime.Limits = .{},
    tls: http2_runtime.TlsConnectOptions = .{},
    /// Direct, exclusive QUIC owner selected by `http3_only`. Pool H3 routing
    /// has its own `Pool.Options.http3` configuration and dispatcher lifetime.
    http3: Http3ConnectOptions = .{},
};

pub const ResponseValue = union(Protocol) {
    http1: http1_runtime.OwnedResponse,
    http2: http2_runtime.OwnedResponse,
    http3: http3_runtime.OwnedHandshakeResponse,
};

pub const EarlyDataMetadata = struct {
    disposition: http3_runtime.EarlyRequestDisposition,
    retry_reason: http3_runtime.EarlyDataRetryReason,
};

const FieldSection = enum { headers, trailers };
const ResponseFields = union(Protocol) {
    http1: []const http1.Header,
    http2: []const http2.Hpack.HeaderField,
    http3: []const http3.Qpack.HeaderField,
};

/// Zero-allocation iterator over one unified response field section.
///
/// Returned names and values borrow the underlying owned response and become
/// invalid when that response is deinitialized. An optional name filter uses
/// the HTTP case-insensitive field-name comparison while retaining original
/// order, spelling, duplicates, and peer Never-Indexed metadata.
pub const HeaderIterator = struct {
    fields: ResponseFields,
    name: ?[]const u8 = null,
    index: usize = 0,

    pub fn next(self: *HeaderIterator) ?Header {
        const count = fieldCount(self.fields);
        while (self.index < count) {
            const result = fieldAt(self.fields, self.index);
            self.index += 1;
            if (self.name) |name| {
                if (!std.ascii.eqlIgnoreCase(result.name, name)) continue;
            }
            return result;
        }
        return null;
    }
};

pub const OwnedResponse = struct {
    allocator: std.mem.Allocator,
    value: ResponseValue,
    early_data: ?EarlyDataMetadata = null,

    pub fn deinit(self: *OwnedResponse) void {
        const allocator = self.allocator;
        switch (self.value) {
            .http1 => |*response| response.deinit(allocator),
            .http2 => |*response| response.deinit(allocator),
            .http3 => |*response| response.deinit(allocator),
        }
        self.* = undefined;
    }

    pub fn protocol(self: OwnedResponse) Protocol {
        return std.meta.activeTag(self.value);
    }

    pub fn status(self: OwnedResponse) u16 {
        return switch (self.value) {
            .http1 => |response| response.response.status,
            .http2 => |response| response.status,
            .http3 => |response| response.response.status,
        };
    }

    pub fn body(self: OwnedResponse) []const u8 {
        return switch (self.value) {
            .http1 => |response| response.response.body,
            .http2 => |response| response.body,
            .http3 => |response| response.response.body,
        };
    }

    pub fn header(self: OwnedResponse, name: []const u8) ?[]const u8 {
        var values = self.headerValues(name);
        return if (values.next()) |field| field.value else null;
    }

    pub fn trailer(self: OwnedResponse, name: []const u8) ?[]const u8 {
        var values = self.trailerValues(name);
        return if (values.next()) |field| field.value else null;
    }

    pub fn headers(self: OwnedResponse) HeaderIterator {
        return fieldIterator(self.value, .headers, null);
    }

    pub fn trailers(self: OwnedResponse) HeaderIterator {
        return fieldIterator(self.value, .trailers, null);
    }

    pub fn headerValues(
        self: OwnedResponse,
        name: []const u8,
    ) HeaderIterator {
        return fieldIterator(self.value, .headers, name);
    }

    pub fn trailerValues(
        self: OwnedResponse,
        name: []const u8,
    ) HeaderIterator {
        return fieldIterator(self.value, .trailers, name);
    }

    pub fn verifyContentDigest(self: OwnedResponse, policy: content_digest.Policy) content_digest.Error!content_digest.Result {
        return switch (self.value) {
            .http1 => |response| response.verifyContentDigest(policy),
            .http2 => |response| response.verifyContentDigest(policy),
            .http3 => |response| response.verifyContentDigest(policy),
        };
    }

    /// Parse every Content-Encoding field without exposing the negotiated
    /// protocol's concrete header representation.
    pub fn contentEncoding(
        self: OwnedResponse,
    ) content_coding.Error!content_coding.Chain {
        return switch (self.value) {
            .http1 => |response| response.response.contentEncoding(),
            .http2 => |response| response.contentEncoding(),
            .http3 => |response| response.response.contentEncoding(),
        };
    }

    /// Decode every Content-Encoding layer in reverse application order.
    /// The encoded response and its headers remain owned and unchanged.
    pub fn decodeContentAlloc(
        self: OwnedResponse,
        allocator: std.mem.Allocator,
        max_output_len: usize,
    ) content_coding.Error!content_coding.DecodedBody {
        return switch (self.value) {
            .http1 => |response| response.response.decodeContentAlloc(
                allocator,
                max_output_len,
            ),
            .http2 => |response| response.decodeContentAlloc(
                allocator,
                max_output_len,
            ),
            .http3 => |response| response.response.decodeContentAlloc(
                allocator,
                max_output_len,
            ),
        };
    }

    /// Caller-buffer counterpart to `decodeContentAlloc`. `scratch` is used
    /// only when the response carries stacked non-identity encodings.
    pub fn decodeContentInto(
        self: OwnedResponse,
        out: []u8,
        scratch: []u8,
    ) content_coding.Error![]u8 {
        return switch (self.value) {
            .http1 => |response| response.response.decodeContentInto(
                out,
                scratch,
            ),
            .http2 => |response| response.decodeContentInto(out, scratch),
            .http3 => |response| response.response.decodeContentInto(
                out,
                scratch,
            ),
        };
    }
};

pub const RedirectedResponse = struct {
    allocator: std.mem.Allocator,
    response: OwnedResponse,
    final_uri: []u8,
    redirect_count: usize,

    pub fn deinit(self: *RedirectedResponse) void {
        const allocator = self.allocator;
        self.response.deinit();
        allocator.free(self.final_uri);
        self.* = undefined;
    }

    pub fn takeResponse(self: *RedirectedResponse) OwnedResponse {
        const response = self.response;
        self.allocator.free(self.final_uri);
        self.* = undefined;
        return response;
    }

    pub fn verifyContentDigest(self: RedirectedResponse, policy: content_digest.Policy) content_digest.Error!content_digest.Result {
        return self.response.verifyContentDigest(policy);
    }

    pub fn contentEncoding(
        self: RedirectedResponse,
    ) content_coding.Error!content_coding.Chain {
        return self.response.contentEncoding();
    }

    pub fn header(self: RedirectedResponse, name: []const u8) ?[]const u8 {
        return self.response.header(name);
    }

    pub fn trailer(self: RedirectedResponse, name: []const u8) ?[]const u8 {
        return self.response.trailer(name);
    }

    pub fn headers(self: RedirectedResponse) HeaderIterator {
        return self.response.headers();
    }

    pub fn trailers(self: RedirectedResponse) HeaderIterator {
        return self.response.trailers();
    }

    pub fn headerValues(
        self: RedirectedResponse,
        name: []const u8,
    ) HeaderIterator {
        return self.response.headerValues(name);
    }

    pub fn trailerValues(
        self: RedirectedResponse,
        name: []const u8,
    ) HeaderIterator {
        return self.response.trailerValues(name);
    }

    pub fn decodeContentAlloc(
        self: RedirectedResponse,
        allocator: std.mem.Allocator,
        max_output_len: usize,
    ) content_coding.Error!content_coding.DecodedBody {
        return self.response.decodeContentAlloc(allocator, max_output_len);
    }

    pub fn decodeContentInto(
        self: RedirectedResponse,
        out: []u8,
        scratch: []u8,
    ) content_coding.Error![]u8 {
        return self.response.decodeContentInto(out, scratch);
    }
};

fn fieldIterator(
    response: ResponseValue,
    section: FieldSection,
    name: ?[]const u8,
) HeaderIterator {
    const fields: ResponseFields = switch (response) {
        .http1 => |value| .{ .http1 = switch (section) {
            .headers => value.response.headers,
            .trailers => value.response.trailers,
        } },
        .http2 => |value| .{ .http2 = switch (section) {
            .headers => value.headers,
            .trailers => value.trailers,
        } },
        .http3 => |value| .{ .http3 = switch (section) {
            .headers => value.response.headers,
            .trailers => value.response.trailers,
        } },
    };
    return .{ .fields = fields, .name = name };
}

fn fieldCount(fields: ResponseFields) usize {
    return switch (fields) {
        inline else => |items| items.len,
    };
}

fn fieldAt(fields: ResponseFields, index: usize) Header {
    return switch (fields) {
        .http1 => |items| blk: {
            const field = items[index];
            break :blk .{ .name = field.name, .value = field.value };
        },
        .http2 => |items| blk: {
            const field = items[index];
            break :blk .{
                .name = field.name,
                .value = field.value,
                .never_indexed = field.never_index,
            };
        },
        .http3 => |items| blk: {
            const field = items[index];
            break :blk .{
                .name = field.name,
                .value = field.value,
                .never_indexed = field.never_indexed,
            };
        },
    };
}

const alpn_prefer_http2 = [_][]const u8{ "h2", "http/1.1" };
const alpn_http1_only = [_][]const u8{"http/1.1"};
const alpn_http2_only = [_][]const u8{"h2"};

pub fn verifiedTlsOptions(
    server_name: []const u8,
    options: Options,
) tls_stream.ClientVerifiedOptions {
    const tls = options.tls;
    return .{
        .server_name = server_name,
        .verify_host = tls.verify_host,
        .ca_bundle = tls.ca_bundle,
        .system_environ = tls.environ,
        .system_store = tls.system_store,
        .root_source = tls.root_source,
        .server_verifier = tls.server_verifier,
        .stapled_ocsp = tls.stapled_ocsp,
        .request_ocsp = tls.request_ocsp,
        .client_identity = tls.client_identity,
        .alpn_protocols = switch (options.protocol_policy) {
            .prefer_http3, .prefer_http2 => &alpn_prefer_http2,
            .http1_only => &alpn_http1_only,
            .http2_only => &alpn_http2_only,
            .http3_only => &.{},
        },
        .cipher_suites = tls.cipher_suites,
        .tls12_cipher_suites = tls.tls12_cipher_suites,
        .protocol_policy = tls.protocol_policy,
        .request_tls12_session_ticket = tls.request_tls12_session_ticket,
        .tls12_ticket_resumption = tls.tls12_ticket_resumption,
        .request_tls13_session_ticket = tls.request_tls13_session_ticket,
        .tls13_ticket_resumption = tls.tls13_ticket_resumption,
        .max_server_handshake_size = tls.max_server_handshake_size,
        .handshake_timeout = tls.tls_handshake_timeout,
    };
}

pub fn selectedProtocol(
    selected_alpn: ?[]const u8,
    options: Options,
) tls_stream.Error!NegotiatedProtocol {
    if (options.protocol_policy == .http3_only) return error.InvalidAlpn;
    if (selected_alpn) |alpn| {
        if (std.mem.eql(u8, alpn, "h2")) {
            if (options.protocol_policy == .http1_only) return error.InvalidAlpn;
            return .http2;
        }
        if (std.mem.eql(u8, alpn, "http/1.1")) {
            if (options.protocol_policy == .http2_only) return error.InvalidAlpn;
            return .http1;
        }
        return error.InvalidAlpn;
    }
    if (options.protocol_policy == .http2_only or
        !options.allow_http1_without_alpn)
    {
        return error.InvalidAlpn;
    }
    return .http1;
}

test "unified HTTP ALPN policy selects only permitted protocols" {
    for ([_]ProtocolPolicy{ .prefer_http2, .prefer_http3 }) |policy| {
        const options: Options = .{ .protocol_policy = policy };
        const tls = verifiedTlsOptions("localhost", options);
        try std.testing.expectEqualStrings("h2", tls.alpn_protocols[0]);
        try std.testing.expectEqualStrings("http/1.1", tls.alpn_protocols[1]);
        try std.testing.expectEqual(NegotiatedProtocol.http2, try selectedProtocol("h2", options));
        try std.testing.expectEqual(NegotiatedProtocol.http1, try selectedProtocol("http/1.1", options));
    }
    try std.testing.expectEqual(
        NegotiatedProtocol.http2,
        try selectedProtocol("h2", .{}),
    );
    try std.testing.expectEqual(
        NegotiatedProtocol.http1,
        try selectedProtocol("http/1.1", .{}),
    );
    try std.testing.expectEqual(
        NegotiatedProtocol.http1,
        try selectedProtocol(null, .{}),
    );
    try std.testing.expectError(
        error.InvalidAlpn,
        selectedProtocol(null, .{ .protocol_policy = .http2_only }),
    );
    try std.testing.expectError(
        error.InvalidAlpn,
        selectedProtocol("h2", .{ .protocol_policy = .http1_only }),
    );
    try std.testing.expectError(
        error.InvalidAlpn,
        selectedProtocol(null, .{ .allow_http1_without_alpn = false }),
    );
    try std.testing.expectError(
        error.InvalidAlpn,
        selectedProtocol("unexpected", .{}),
    );
}

test "H3 connect options expose flat handshake and session accessors" {
    var options: Http3ConnectOptions = .{};
    options.nativeHandshake().alpn_protocols = &.{"h3"};
    options.nativeHandshake().server_name = "example.test";
    options.nativeHandshake().max_crypto_buffer = 512 * 1024;
    options.sessionOptions().max_body_bytes = 32 * 1024 * 1024;
    try std.testing.expectEqualStrings(
        "h3",
        options.handshake.handshake.alpn_protocols[0],
    );
    try std.testing.expectEqualStrings(
        "example.test",
        options.handshake.handshake.server_name.?,
    );
    try std.testing.expectEqual(
        @as(usize, 512 * 1024),
        options.handshake.handshake.max_crypto_buffer,
    );
    try std.testing.expectEqual(
        @as(usize, 32 * 1024 * 1024),
        options.handshake.session.max_body_bytes,
    );
}

test "H3 application datagram size caps the PMTUD probe and socket cap" {
    var options: Http3ConnectOptions = .{};
    const default_cap = options.limits.quic.max_datagram_size;
    try std.testing.expect(
        options.handshake.handshake.initial_one_rtt_config.enable_pmtud,
    );
    options.setApplicationDatagramSize(1400);
    try std.testing.expectEqual(@as(usize, 1400), options.applicationDatagramSize());
    try std.testing.expectEqual(
        @as(usize, 1400),
        options.handshake.handshake.initial_one_rtt_config.pmtud_max_probe_size,
    );
    try std.testing.expect(
        options.handshake.handshake.initial_one_rtt_config.enable_pmtud,
    );
    try std.testing.expectEqual(default_cap, options.limits.quic.max_datagram_size);
    options.setApplicationDatagramSize(default_cap + 512);
    try std.testing.expectEqual(
        default_cap + 512,
        options.limits.quic.max_datagram_size,
    );
    options.setApplicationDatagramSize(1200);
    try std.testing.expectEqual(@as(usize, 1200), options.applicationDatagramSize());
    try std.testing.expectEqual(
        @as(usize, 1200),
        options.handshake.handshake.initial_one_rtt_config.pmtud_max_probe_size,
    );
    // A cap at the QUIC minimum cannot grow, so active probing is disabled.
    try std.testing.expect(
        !options.handshake.handshake.initial_one_rtt_config.enable_pmtud,
    );
    // Lowering the application size does not discard the larger socket cap.
    try std.testing.expectEqual(
        default_cap + 512,
        options.limits.quic.max_datagram_size,
    );
}
