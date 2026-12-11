//! Authenticated WebTransport Session multiplexing over one HTTP/3 connection.
//!
//! The connection remains the sole UDP reader and owns HTTP/3/QPACK state.
//! Each accepted Session owns only its response metadata, associated-stream
//! registry, and Capsule control state, so hash-map growth never moves QUIC.

const std = @import("std");
const ConnectionIds = @import("../../quic/client_connection_ids.zig").Storage;
const webtransport = @import("../mod.zig");
const http3 = @import("../../http3/mod.zig");
const quic = @import("../../quic/mod.zig");
const tls_stream = @import("../../tls/mod.zig").stream;
const client_trust = @import("../../quic/client_trust.zig");
const deadline_policy = @import("../../internal/deadline.zig");
const round_robin = @import("../../internal/round_robin.zig");
const connect_headers = @import("connect/headers.zig");
const connect_negotiation = @import("connect/negotiation.zig");
const session_capacity = @import("connect/session_capacity.zig");
const application_protocol = webtransport.application_protocol;
const session_control = @import("session_control.zig");
const handshake_stream = @import("stream.zig");
const incremental_stream = @import("stream_incremental.zig");
const stream_association = @import("stream_association.zig");
const terminal = @import("endpoint_client/terminal.zig");
const open_cleanup = @import("endpoint_client/open_cleanup.zig");
const early_streams = @import("association/early_streams.zig");
const connection_lifecycle = @import("connection_lifecycle.zig");
const flow_grant = @import("flow/grant.zig");
const flow_open = @import("flow/open.zig");
const flow_write = @import("flow/write.zig");
const flow_cancel = @import("flow/cancel.zig");
const close_write = @import("endpoint_client/close.zig");
const flow_datagram = @import("flow/datagram.zig");
const drain_write = @import("endpoint_client/drain.zig");

const net = std.Io.net;

pub const Error = webtransport.Error || http3.runtime.Error ||
    quic.runtime.ReceiveTimeoutError || session_control.Error || error{
    InvalidConnect,
    InvalidSessionState,
    MessageTooLarge,
    SessionRejected,
    SessionLimitExceeded,
};
pub const TimeoutError = Error || quic.runtime.ReceiveTimeoutError;

pub const Options = struct {
    limits: http3.runtime.Limits = .{},
    /// Transport-wide initial Session quotas; zero remains zero on the wire.
    initial_flow_limits: ?webtransport.flow_control.Limits = null,
    /// Require negotiated Session flow control before sending any CONNECT.
    require_session_flow_control: bool = false,
    /// Native QUIC/TLS options. URI connects install platform roots when no
    /// trust material is configured; set `handshake.server_auth`, a native
    /// store, an environment, or a non-default root source to replace that
    /// policy. Empty connection IDs are generated per connection. Direct
    /// address helpers keep the explicit-configuration contract.
    h3: http3.runtime.HandshakeClientOptions = .{ .handshake = .{
        .original_destination_connection_id = &.{},
        .local_connection_id = &.{},
    } },
    /// Local memory/admission bound independent of the server SETTINGS value.
    max_sessions: usize = 16,
    /// Connection-wide bounds for peer streams received before their CONNECT
    /// response has been promoted into an active Session.
    early_connect_streams: early_streams.Limits = .{},
    /// Optional SOCKS5 UDP route used by URI connection helpers.
    socks5_proxy: ?http3.socks5_runtime.Proxy = null,
};

pub const SessionOptions = struct {
    authority: []const u8,
    path: []const u8 = "/",
    origin: []const u8 = "/",
    headers: []const http3.Qpack.HeaderField = &.{},
    max_streams: usize = 128,
    max_rejection_body_bytes: usize = 1024 * 1024,
    application_protocols: application_protocol.Policy = .{},
};

pub const Rejection = struct {
    response: http3.DecodedResponseHead,
    response_body: []u8,
    response_trailers: []http3.Qpack.HeaderField,

    pub fn status(self: Rejection) u16 {
        return self.response.status;
    }

    pub fn headers(self: Rejection) []const http3.Qpack.HeaderField {
        return self.response.headers;
    }

    pub fn responseHeader(self: Rejection, name: []const u8) ?[]const u8 {
        return findHeader(self.response.headers, name);
    }

    /// Original accessor name; `responseHeader` is the shared spelling across
    /// the other attempt and rejection types.
    pub fn header(self: Rejection, name: []const u8) ?[]const u8 {
        return self.responseHeader(name);
    }

    pub fn body(self: Rejection) []const u8 {
        return self.response_body;
    }

    pub fn trailers(self: Rejection) []const http3.Qpack.HeaderField {
        return self.response_trailers;
    }

    pub fn deinit(self: *Rejection, allocator: std.mem.Allocator) void {
        self.response.deinit(allocator);
        allocator.free(self.response_body);
        http3.Qpack.freeDecodedFields(allocator, self.response_trailers);
        self.* = undefined;
    }
};

pub const OpenResult = union(enum) {
    accepted: *Session,
    rejected: Rejection,

    pub fn deinit(self: *OpenResult, client: *Client) void {
        switch (self.*) {
            .accepted => {},
            .rejected => |*value| value.deinit(client.allocator),
        }
        self.* = undefined;
    }
};

pub const Event = union(enum) {
    stream: incremental_stream.Read,
    datagram: http3.runtime.OwnedConnectDatagram,
    session: session_control.Event,

    pub fn deinit(self: *Event, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .datagram => |*value| value.deinit(allocator),
            .stream, .session => {},
        }
        self.* = undefined;
    }
};

pub const AnyEvent = struct {
    session_id: webtransport.SessionId,
    event: Event,

    pub fn deinit(self: *AnyEvent, allocator: std.mem.Allocator) void {
        self.event.deinit(allocator);
        self.* = undefined;
    }
};

pub const Session = struct {
    session_id: webtransport.SessionId,
    response: http3.DecodedResponseHead,
    streams: webtransport.StreamRegistry,
    control: session_control.Control,
    close_response_pending: bool = false,
    close_state: close_write.State = .{},
    drain_state: drain_write.State = .{},

    pub fn applicationProtocol(self: Session) ?application_protocol.String {
        return application_protocol.selected(self.response.headers);
    }

    pub fn id(self: Session) webtransport.SessionId {
        return self.session_id;
    }

    pub fn responseHeader(self: Session, name: []const u8) ?[]const u8 {
        return findHeader(self.response.headers, name);
    }

    pub fn stableId(
        self: *Session,
        client: *Client,
    ) Error!quic.one_rtt.StableConnectionId {
        try self.validateOwner(client);
        return client.stableId();
    }

    /// Current QUIC peer path for the connection owning this session.
    pub fn remoteAddress(
        self: *Session,
        client: *Client,
    ) Error!std.Io.net.IpAddress {
        try self.validateOwner(client);
        return client.remoteAddress();
    }

    fn deinit(self: *Session, client: *Client) void {
        client.h3.closeConnectDatagramAssociation(
            self.session_id.value,
        ) catch {};
        self.response.deinit(client.allocator);
        self.control.deinit();
        self.streams.deinit();
        self.close_state.clear();
        self.* = undefined;
    }

    fn validateOwner(self: *Session, client: *Client) Error!void {
        if (client.sessions.get(self.session_id.value) != self) {
            return error.InvalidSessionState;
        }
    }

    pub fn sendDatagram(
        self: *Session,
        client: *Client,
        payload: []const u8,
    ) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try flow_datagram.prepareSend(&self.control, &client.h3, &self.streams);
        try flow_datagram.sendDatagram(&self.control, &client.h3, &self.streams, self.session_id.value, payload);
    }

    pub fn sendDatagramWithTimeout(
        self: *Session,
        client: *Client,
        payload: []const u8,
        timeout: std.Io.Duration,
    ) TimeoutError!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendDatagramWithDeadline(
            client,
            payload,
            .fromNow(client.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    pub fn sendDatagramWithDeadline(
        self: *Session,
        client: *Client,
        payload: []const u8,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!void {
        _ = try deadline_policy.usableAwake(client.h3.established.connection.endpoint.io, deadline);
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try flow_datagram.prepareSend(&self.control, &client.h3, &self.streams);
        try flow_datagram.sendWithDeadline(
            &self.control,
            &client.h3,
            &self.streams,
            self.session_id.value,
            payload,
            deadline,
        );
    }

    pub fn maxDatagramPayloadSize(
        self: *Session,
        client: *Client,
    ) ?usize {
        self.validateOwner(client) catch return null;
        return client.h3.maxConnectDatagramPayloadSize(
            self.session_id.value,
        );
    }

    pub fn openBidirectionalStream(
        self: *Session,
        client: *Client,
    ) Error!u62 {
        return self.openStream(client, .bidirectional);
    }

    pub fn openUnidirectionalStream(
        self: *Session,
        client: *Client,
    ) Error!u62 {
        return self.openStream(client, .unidirectional);
    }

    fn openStream(
        self: *Session,
        client: *Client,
        direction: webtransport.StreamDirection,
    ) Error!u62 {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try self.control.ensureOpen();
        return flow_open.open(&self.control, &client.h3, &self.streams, direction, null, false) catch |err| switch (err) {
            error.Timeout, error.ConcurrencyUnavailable => unreachable,
            else => return @errorCast(err),
        };
    }

    pub fn sendStream(
        self: *Session,
        client: *Client,
        stream_id: u62,
        payload: []const u8,
        fin: bool,
    ) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try self.control.ensureOpen();
        try flow_write.send(
            &self.control,
            &client.h3,
            &self.streams,
            self.session_id,
            stream_id,
            payload,
            fin,
        );
    }

    pub fn sendStreamWithTimeout(
        self: *Session,
        client: *Client,
        stream_id: u62,
        payload: []const u8,
        fin: bool,
        committed: *usize,
        timeout: std.Io.Duration,
    ) TimeoutError!void {
        committed.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendStreamWithDeadline(
            client,
            stream_id,
            payload,
            fin,
            committed,
            .fromNow(client.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    pub fn sendStreamWithDeadline(
        self: *Session,
        client: *Client,
        stream_id: u62,
        payload: []const u8,
        fin: bool,
        committed: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!void {
        committed.* = 0;
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try self.control.ensureOpen();
        try flow_write.sendWithDeadline(
            &self.control,
            &client.h3,
            &self.streams,
            self.session_id,
            stream_id,
            payload,
            fin,
            committed,
            deadline,
        );
    }

    /// Send one stream from borrowed payload slices. The slices stay borrowed
    /// until the call completes, including bounded-write retries.
    pub fn sendStreamSlices(
        self: *Session,
        client: *Client,
        stream_id: u62,
        parts: []const []const u8,
        fin: bool,
    ) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try self.control.ensureOpen();
        try flow_write.sendSlices(
            &self.control,
            &client.h3,
            &self.streams,
            self.session_id,
            stream_id,
            parts,
            fin,
        );
    }

    pub fn sendStreamSlicesWithTimeout(
        self: *Session,
        client: *Client,
        stream_id: u62,
        parts: []const []const u8,
        fin: bool,
        committed: *usize,
        timeout: std.Io.Duration,
    ) TimeoutError!void {
        committed.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendStreamSlicesWithDeadline(
            client,
            stream_id,
            parts,
            fin,
            committed,
            .fromNow(client.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    pub fn sendStreamSlicesWithDeadline(
        self: *Session,
        client: *Client,
        stream_id: u62,
        parts: []const []const u8,
        fin: bool,
        committed: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!void {
        committed.* = 0;
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try self.control.ensureOpen();
        try flow_write.sendSlicesWithDeadline(
            &self.control,
            &client.h3,
            &self.streams,
            self.session_id,
            stream_id,
            parts,
            fin,
            committed,
            deadline,
        );
    }

    pub fn resetStream(
        self: *Session,
        client: *Client,
        stream_id: u62,
        code: u32,
    ) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try flow_cancel.cancel(&self.control, &client.h3, &self.streams, stream_id, code, .reset);
    }

    pub fn stopStream(
        self: *Session,
        client: *Client,
        stream_id: u62,
        code: u32,
    ) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        defer _ = client.observeConnection();
        try flow_cancel.cancel(&self.control, &client.h3, &self.streams, stream_id, code, .stop);
    }

    const StreamControl = @import("endpoint_client/stream_control.zig").Controller(struct {
        pub const SessionType = Session;
        pub const ClientType = Client;
        pub const ErrorType = Error;
        pub const TimeoutErrorType = TimeoutError;
        pub const validateOwner = Session.validateOwner;
        pub const ensureConnectionOpen = Client.ensureConnectionOpen;
        pub const observeConnection = Client.observeConnection;
    });

    pub const resetStreamWithTimeout = StreamControl.resetStreamWithTimeout;
    pub const resetStreamWithDeadline = StreamControl.resetStreamWithDeadline;
    pub const resetStreamReliably = StreamControl.resetStreamReliably;
    pub const resetStreamReliablyWithTimeout = StreamControl.resetStreamReliablyWithTimeout;
    pub const resetStreamReliablyWithDeadline = StreamControl.resetStreamReliablyWithDeadline;
    pub const stopStreamWithTimeout = StreamControl.stopStreamWithTimeout;
    pub const stopStreamWithDeadline = StreamControl.stopStreamWithDeadline;

    const Drain = drain_write.Controller(struct {
        pub const SessionType = Session;
        pub const ClientType = Client;
        pub const ErrorType = Error;
        pub const TimeoutErrorType = TimeoutError;
        pub const validateOwner = Session.validateOwner;
        pub const ensureConnectionOpen = Client.ensureConnectionOpen;
        pub const observeConnection = Client.observeConnection;
        pub const advanceOnce = terminal.advanceOnce;
    });

    /// Send the advisory WT_DRAIN_SESSION capsule. Streams and DATAGRAMs stay
    /// usable after completion; incomplete DATA progress remains retryable.
    pub const drain = Drain.drain;
    pub const drainWithTimeout = Drain.drainWithTimeout;
    pub const drainWithDeadline = Drain.drainWithDeadline;

    const Close = close_write.Controller(struct {
        pub const SessionType = Session;
        pub const ClientType = Client;
        pub const ErrorType = Error;
        pub const TimeoutErrorType = TimeoutError;
        pub const validateOwner = Session.validateOwner;
        pub const ensureConnectionOpen = Client.ensureConnectionOpen;
        pub const observeConnection = Client.observeConnection;
        pub const advanceOnce = terminal.advanceOnce;
    });

    /// Send CLOSE/CONNECT FIN and terminate associated streams. A failed
    /// submission retains the encoded metadata and DATA progress for retry.
    pub const close = Close.close;
    /// Relative budget covering CLOSE, FIN and associated-stream cleanup.
    pub const closeWithTimeout = Close.closeWithTimeout;
    /// Resume closure under one absolute awake-clock deadline. Retry with the
    /// same code/reason; polling and removal also preserve pending metadata.
    pub const closeWithDeadline = Close.closeWithDeadline;

    pub fn grantData(self: *Session, client: *Client, maximum: u64) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        return flow_grant.send(&self.control, &client.h3, &self.streams, .{ .max_data = maximum });
    }

    pub fn grantStreams(self: *Session, client: *Client, direction: webtransport.StreamDirection, maximum: u64) Error!void {
        try self.validateOwner(client);
        try client.ensureConnectionOpen();
        const capsule: webtransport.Capsule = switch (direction) {
            .bidirectional => .{ .max_streams_bidi = maximum },
            .unidirectional => .{ .max_streams_uni = maximum },
        };
        return flow_grant.send(&self.control, &client.h3, &self.streams, capsule);
    }
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    h3: http3.runtime.HandshakeClient,
    max_sessions: usize,
    require_session_flow_control: bool = false,
    early_connect_streams: early_streams.Limits = .{},
    sessions: std.AutoHashMapUnmanaged(u62, *Session) = .empty,
    pending_open_cleanup: open_cleanup.Pending = .{},
    last_ready_session_id: ?u62 = null,

    fn observeConnection(self: *Client) bool {
        const terminating = connection_lifecycle.terminating(&self.h3.established.connection);
        var sessions = self.sessions.valueIterator();
        while (sessions.next()) |session_ptr| {
            if (!terminating) {
                connection_lifecycle.observeConnectSend(&session_ptr.*.control, &self.h3);
                connection_lifecycle.observeConnectReceive(&session_ptr.*.control, &self.h3);
                continue;
            }
            _ = connection_lifecycle.observe(&session_ptr.*.control, &self.h3, &session_ptr.*.streams);
            session_ptr.*.close_response_pending = false;
            session_ptr.*.close_state.clear();
            session_ptr.*.drain_state.clear();
        }
        return terminating;
    }

    fn ensureConnectionOpen(self: *Client) Error!void {
        if (self.observeConnection()) return error.ConnectionClosed;
        try self.pending_open_cleanup.advance(&self.h3);
    }

    fn liveSessionCount(self: *const Client) usize {
        var count: usize = 0;
        var sessions = self.sessions.valueIterator();
        while (sessions.next()) |session_ptr| count += @intFromBool(!session_ptr.*.control.state.closed);
        return count;
    }

    /// Bind a multi-session WebTransport endpoint client. Each opened session
    /// borrows the endpoint's single QUIC connection; `max_sessions` bounds
    /// concurrent CONNECT sessions.
    pub fn connect(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        server: net.IpAddress,
        options: Options,
    ) Error!Client {
        if (options.max_sessions == 0) return error.InvalidSessionState;
        const h3_options = try resolvedH3Options(options.h3, options.initial_flow_limits, options.require_session_flow_control);
        return .{
            .allocator = allocator,
            .h3 = try http3.runtime.HandshakeClient.connect(
                allocator,
                io,
                local_address,
                server,
                options.limits,
                h3_options,
            ),
            .max_sessions = options.max_sessions,
            .require_session_flow_control = options.require_session_flow_control,
            .early_connect_streams = options.early_connect_streams,
        };
    }

    pub fn connectWithDeadline(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        server: net.IpAddress,
        options: Options,
        deadline: std.Io.Clock.Timestamp,
    ) Error!Client {
        if (options.max_sessions == 0) return error.InvalidSessionState;
        return .{
            .allocator = allocator,
            .h3 = try http3.runtime.HandshakeClient.connectWithDeadline(
                allocator,
                io,
                local_address,
                server,
                options.limits,
                try resolvedH3Options(options.h3, options.initial_flow_limits, options.require_session_flow_control),
                deadline,
            ),
            .max_sessions = options.max_sessions,
            .require_session_flow_control = options.require_session_flow_control,
            .early_connect_streams = options.early_connect_streams,
        };
    }

    pub fn connectWithTimeout(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        server: net.IpAddress,
        options: Options,
        timeout: std.Io.Duration,
    ) Error!Client {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return connectWithDeadline(
            allocator,
            io,
            local_address,
            server,
            options,
            .fromNow(io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    pub fn connectUri(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        uri_text: []const u8,
        options: Options,
    ) Error!Client {
        return connectUriBefore(
            allocator,
            io,
            local_address,
            uri_text,
            options,
            null,
        );
    }

    pub fn connectUriWithDeadline(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        uri_text: []const u8,
        options: Options,
        deadline: std.Io.Clock.Timestamp,
    ) Error!Client {
        return connectUriBefore(
            allocator,
            io,
            local_address,
            uri_text,
            options,
            try deadline_policy.usableAwake(io, deadline),
        );
    }

    pub fn connectUriWithTimeout(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        uri_text: []const u8,
        options: Options,
        timeout: std.Io.Duration,
    ) Error!Client {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return connectUriWithDeadline(
            allocator,
            io,
            local_address,
            uri_text,
            options,
            .fromNow(io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    fn connectUriBefore(
        allocator: std.mem.Allocator,
        io: std.Io,
        local_address: net.IpAddress,
        uri_text: []const u8,
        options: Options,
        deadline: ?std.Io.Clock.Timestamp,
    ) Error!Client {
        if (options.max_sessions == 0) return error.InvalidSessionState;
        const connect_deadline = if (deadline) |until|
            try http3.runtime.cappedConnectDeadline(io, until, options.h3.connect_timeout)
        else
            try http3.runtime.connectDeadline(io, options.h3.connect_timeout);
        const uri = std.Uri.parse(uri_text) catch return error.InvalidUri;
        var endpoint = try http3.runtime.uriEndpoint(allocator, uri);
        defer endpoint.deinit();
        var h3_options = try resolvedH3Options(options.h3, options.initial_flow_limits, options.require_session_flow_control);
        h3_options.connect_timeout = null;
        if (h3_options.handshake.server_name == null) {
            h3_options.handshake.server_name = endpoint.tls_host;
        }
        // URI connects own the QUIC identity, so callers only need to supply
        // IDs when they need reproducibility or resumption continuity.
        var connection_ids: ConnectionIds = .{};
        try connection_ids.prepareBefore(io, &h3_options.handshake, connect_deadline);
        // The HTTP/1, HTTP/2 and WebSocket URI clients verify servers with the
        // platform roots by default. Keep the URI WebTransport client
        // consistent instead of silently skipping authentication when no
        // explicit trust material is configured; the temporary store lives
        // only for the synchronous handshake.
        var system_store: ?quic.tls.trust.SystemStore = null;
        defer if (system_store) |*store| store.deinit();
        try client_trust.applyPlatformRootDefaultBefore(
            allocator,
            io,
            &h3_options.handshake,
            &system_store,
            connect_deadline,
        );
        const h3_client = if (options.socks5_proxy) |proxy|
            if (connect_deadline) |absolute|
                try http3.socks5_runtime.connectHostWithDeadline(
                    allocator,
                    io,
                    local_address,
                    proxy,
                    endpoint.tls_host,
                    endpoint.port,
                    options.limits,
                    h3_options,
                    absolute,
                )
            else
                try http3.socks5_runtime.connectHost(
                    allocator,
                    io,
                    local_address,
                    proxy,
                    endpoint.tls_host,
                    endpoint.port,
                    options.limits,
                    h3_options,
                )
        else if (connect_deadline) |absolute|
            try http3.runtime.HandshakeClient.connectUriWithDeadline(
                allocator,
                io,
                local_address,
                uri,
                options.limits,
                h3_options,
                absolute,
            )
        else
            try http3.runtime.HandshakeClient.connectUri(
                allocator,
                io,
                local_address,
                uri,
                options.limits,
                h3_options,
            );
        return .{
            .allocator = allocator,
            .h3 = h3_client,
            .max_sessions = options.max_sessions,
            .require_session_flow_control = options.require_session_flow_control,
            .early_connect_streams = options.early_connect_streams,
        };
    }

    pub fn deinit(self: *Client) void {
        var iterator = self.sessions.valueIterator();
        while (iterator.next()) |entry| {
            entry.*.deinit(self);
            self.allocator.destroy(entry.*);
        }
        self.sessions.deinit(self.allocator);
        self.pending_open_cleanup.deinit(self.allocator);
        self.h3.deinit();
        self.* = undefined;
    }

    pub fn session(
        self: *Client,
        session_id: webtransport.SessionId,
    ) ?*Session {
        return self.sessions.get(session_id.value);
    }

    pub fn sessionCount(self: *const Client) usize {
        return self.sessions.count();
    }

    pub fn address(self: Client) net.IpAddress {
        return self.h3.address();
    }

    pub fn remoteAddress(self: Client) net.IpAddress {
        return self.h3.established.connection.peerAddress();
    }

    pub fn stableId(self: *const Client) quic.one_rtt.StableConnectionId {
        return self.h3.established.connection.stableId();
    }

    pub fn remoteAddressValidated(self: Client) bool {
        return self.h3.established.connection.peerAddressValidated();
    }

    pub fn rttNanos(self: Client) ?u64 {
        return self.h3.established.connection.stats().smoothed_rtt_ns;
    }

    pub fn stats(self: Client) quic.one_rtt.ConnectionStats {
        return self.h3.established.connection.stats();
    }

    pub fn exportKeyingMaterial(
        self: *const Client,
        label: []const u8,
        context: []const u8,
        out: []u8,
    ) Error!void {
        try self.h3.exportKeyingMaterial(label, context, out);
    }

    pub fn peerCertificates(self: *const Client) ?[]const []const u8 {
        return self.h3.peerCertificates();
    }

    pub fn negotiatedAlpn(self: Client) []const u8 {
        return self.h3.negotiatedAlpn();
    }

    pub fn negotiatedCipherSuite(
        self: Client,
    ) quic.tls.cipher_suite.Suite {
        return self.h3.negotiatedCipherSuite();
    }

    pub fn negotiatedTranscriptHash(
        self: Client,
    ) quic.tls.secret.Hash {
        return self.h3.negotiatedTranscriptHash();
    }

    /// QUIC mandates TLS 1.3; the optional shape matches the other transports.
    pub fn negotiatedTlsProtocol(self: Client) ?tls_stream.Protocol {
        _ = self;
        return .tls13;
    }

    pub fn wasTlsSessionResumed(self: Client) ?bool {
        return self.h3.established.resumed;
    }

    /// Whether the peer accepted, rejected or did not receive a 0-RTT offer
    /// on the endpoint connection.
    pub fn earlyDataStatus(
        self: Client,
    ) @TypeOf(self.h3.established.early_data_status) {
        return self.h3.established.early_data_status;
    }

    pub fn initiateKeyUpdate(self: *Client) Error!void {
        try self.h3.initiateKeyUpdate();
    }

    pub fn closeConnection(
        self: *Client,
        application_error_code: u62,
        reason: []const u8,
    ) Error!void {
        if (reason.len > connection_lifecycle.max_close_reason) return error.InvalidSessionState;
        defer _ = self.observeConnection();
        try self.h3.established.connection.closeApplication(application_error_code, reason);
    }

    pub fn openSession(
        self: *Client,
        options: SessionOptions,
    ) Error!*Session {
        var result = try self.openSessionAttempt(options);
        return self.requireAcceptedResult(&result);
    }

    pub fn openSessionWithDeadline(
        self: *Client,
        options: SessionOptions,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!*Session {
        var result = try self.openSessionAttemptWithDeadline(
            options,
            deadline,
        );
        return self.requireAcceptedResult(&result);
    }

    pub fn openSessionWithTimeout(
        self: *Client,
        options: SessionOptions,
        timeout: std.Io.Duration,
    ) TimeoutError!*Session {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.openSessionWithDeadline(
            options,
            .fromNow(self.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    fn requireAcceptedResult(
        self: *Client,
        result: *OpenResult,
    ) Error!*Session {
        return switch (result.*) {
            .accepted => |session_value| session_value,
            .rejected => |*rejection| {
                rejection.deinit(self.allocator);
                return error.SessionRejected;
            },
        };
    }

    pub fn openSessionAttempt(
        self: *Client,
        options: SessionOptions,
    ) Error!OpenResult {
        return self.openSessionAttemptBefore(options, null);
    }

    pub fn openSessionAttemptWithDeadline(
        self: *Client,
        options: SessionOptions,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!OpenResult {
        _ = try deadline_policy.usableAwake(
            self.h3.established.connection.endpoint.io,
            deadline,
        );
        return self.openSessionAttemptBefore(options, deadline);
    }

    pub fn openSessionAttemptWithTimeout(
        self: *Client,
        options: SessionOptions,
        timeout: std.Io.Duration,
    ) TimeoutError!OpenResult {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.openSessionAttemptWithDeadline(
            options,
            .fromNow(self.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    fn openSessionAttemptBefore(
        self: *Client,
        options: SessionOptions,
        deadline: ?std.Io.Clock.Timestamp,
    ) TimeoutError!OpenResult {
        try validateSessionOptions(options);
        try self.ensureConnectionOpen();
        try connect_negotiation.ensureCanStart(&self.h3);
        var offer = try application_protocol.Request.init(self.allocator, options.application_protocols, options.headers);
        defer offer.deinit(self.allocator);
        defer _ = self.observeConnection();
        try @import("../settings/flow.zig").validateRequired(self.h3.options.local_settings, self.require_session_flow_control);
        const version = try connect_negotiation.prepareClient(&self.h3, deadline);
        try connect_negotiation.requireFlowControl(self.h3.options.local_settings, self.h3.control.settings.peer, self.require_session_flow_control);
        const peer = self.h3.control.settings.peer;
        const retained = self.sessions.count() + self.pending_open_cleanup.count();
        const live = self.liveSessionCount() + self.pending_open_cleanup.liveCount();
        if (retained >= self.max_sessions or
            live >= session_capacity.clientConcurrentLimit(self.max_sessions, peer.webtransport_max_sessions) or
            !session_capacity.permitsAdditional(version, self.h3.options.local_settings, peer, live))
        {
            return error.SessionLimitExceeded;
        }

        var header_stack: [connect_headers.stack_capacity]http3.Qpack.HeaderField =
            undefined;
        var headers = try connect_headers.prepareRequestWithOffer(
            self.allocator,
            options.origin,
            options.headers,
            &header_stack,
            version,
            &offer,
        );
        defer headers.deinit(self.allocator);
        try self.sessions.ensureUnusedCapacity(self.allocator, 1);
        try self.pending_open_cleanup.reserve(self.allocator);
        const request = http3.Request{
            .method = "CONNECT",
            .path = options.path,
            .scheme = "https",
            .authority = options.authority,
            .headers = headers.fields,
        };
        var request_owner: ?u62 = null;
        var protocol_failure = false;
        errdefer if (request_owner) |id| self.pending_open_cleanup.abandon(&self.h3, id, if (protocol_failure) webtransport.ApplicationErrorCode.alpn_error else http3.ApplicationErrorCode.request_cancelled);
        const stream_id = if (deadline) |absolute|
            try self.h3.startRequestOwnedWithDeadline(request, null, &request_owner, absolute)
        else
            try self.h3.startRequestOwned(request, null, &request_owner);
        const session_id = webtransport.SessionId.init(stream_id);
        var streams = try handshake_stream.initRegistry(
            self.allocator,
            session_id,
            .client,
            self.h3.options.local_settings,
            peer,
            options.max_streams,
            null,
            null,
        );
        errdefer streams.deinit();
        var control = try session_control.Control.init(
            self.allocator,
            session_id,
        );
        errdefer control.deinit();
        const session_value = try self.allocator.create(Session);
        errdefer self.allocator.destroy(session_value);

        var response = try self.receiveFinalResponse(stream_id, deadline);
        if (response.status < 200 or response.status >= 300) {
            const rejection = try self.receiveRejection(
                stream_id,
                response,
                options.max_rejection_body_bytes,
                deadline,
            );
            streams.deinit();
            control.deinit();
            self.allocator.destroy(session_value);
            return .{ .rejected = rejection };
        }
        errdefer response.deinit(self.allocator);
        try validateSuccessfulResponse(response);
        _ = offer.validateResponse(response.headers) catch |err| {
            protocol_failure = true;
            return err;
        };
        if (deadline) |absolute| {
            _ = try deadline_policy.usableAwake(
                self.h3.established.connection.endpoint.io,
                absolute,
            );
        }
        var early_state = early_streams.State{
            .limits = self.early_connect_streams,
        };
        defer early_state.deinit(self.allocator);
        try early_streams.classifyBeforeAdmission(
            &early_state,
            self.allocator,
            &self.h3.established.connection,
            self.earlyOwners(),
            deadline,
        );
        try self.h3.detachResponseStream(stream_id);
        session_value.* = .{
            .session_id = session_id,
            .response = response,
            .streams = streams,
            .control = control,
        };
        connection_lifecycle.activate(&session_value.control, &self.h3, &session_value.streams);
        self.sessions.putAssumeCapacityNoClobber(stream_id, session_value);
        return .{ .accepted = session_value };
    }

    fn receiveFinalResponse(
        self: *Client,
        stream_id: u62,
        deadline: ?std.Io.Clock.Timestamp,
    ) TimeoutError!http3.DecodedResponseHead {
        while (true) {
            var event = (if (deadline) |absolute|
                try self.h3.receiveResponseEventWithDeadline(
                    stream_id,
                    absolute,
                )
            else
                try self.h3.receiveResponseEvent(stream_id)) orelse continue;
            defer event.deinit(self.allocator);
            switch (event) {
                .head => |*head| {
                    if (head.* != .response) return error.InvalidConnect;
                    if (head.response.status < 200) continue;
                    const response = head.response;
                    event = .finished;
                    return response;
                },
                else => return error.InvalidConnect,
            }
        }
    }

    fn receiveRejection(
        self: *Client,
        stream_id: u62,
        response: http3.DecodedResponseHead,
        max_body_bytes: usize,
        deadline: ?std.Io.Clock.Timestamp,
    ) TimeoutError!Rejection {
        errdefer {
            var owned = response;
            owned.deinit(self.allocator);
        }
        if ((response.content_length orelse 0) > max_body_bytes) {
            return error.MessageTooLarge;
        }
        var body: std.ArrayList(u8) = .empty;
        errdefer body.deinit(self.allocator);
        if (response.content_length) |expected| {
            try body.ensureTotalCapacityPrecise(self.allocator, expected);
        }
        var trailers: []http3.Qpack.HeaderField = &.{};
        errdefer http3.Qpack.freeDecodedFields(self.allocator, trailers);
        var scratch: [16 * 1024]u8 = undefined;
        while (true) {
            var event = (if (deadline) |absolute|
                try self.h3.receiveResponseEventWithDeadline(
                    stream_id,
                    absolute,
                )
            else
                try self.h3.receiveResponseEvent(stream_id)) orelse continue;
            defer event.deinit(self.allocator);
            switch (event) {
                .data_available => {
                    const remaining = max_body_bytes -| body.items.len;
                    const count = try self.h3.readResponseData(
                        stream_id,
                        scratch[0..@min(scratch.len, remaining +| 1)],
                    );
                    if (count > remaining) return error.MessageTooLarge;
                    try body.appendSlice(self.allocator, scratch[0..count]);
                },
                .trailers => |value| {
                    if (trailers.len != 0) return error.InvalidConnect;
                    trailers = value.fields;
                    event = .finished;
                },
                .finished => break,
                .push_promise => continue,
                .head => return error.InvalidConnect,
            }
        }
        const owned_body = if (response.content_length != null)
            body.toOwnedSliceAssert()
        else
            try body.toOwnedSlice(self.allocator);
        return .{
            .response = response,
            .response_body = owned_body,
            .response_trailers = trailers,
        };
    }

    const Removal = @import("endpoint_client/remove.zig").Controller(struct {
        pub const ClientType = Client;
        pub const ErrorType = Error;
        pub const TimeoutErrorType = TimeoutError;
        pub const observeConnection = Client.observeConnection;
        pub const deinitSession = Session.deinit;
    });

    /// Complete terminal submissions before releasing an active Session.
    /// Failed submissions retain its owner and exact CLOSE progress for retry.
    pub const removeSession = Removal.removeSession;
    /// Bound CLOSE, FIN and all associated-stream cleanup with one budget.
    pub const removeSessionWithTimeout = Removal.removeSessionWithTimeout;
    /// Resume removal under one awake deadline without replaying prior output.
    pub const removeSessionWithDeadline = Removal.removeSessionWithDeadline;

    pub fn poll(
        self: *Client,
        session_id: webtransport.SessionId,
        stream_buffer: []u8,
    ) Error!?Event {
        try self.ensureConnectionOpen();
        if (stream_buffer.len == 0) return error.BufferTooShort;
        const session_value = self.session(session_id) orelse
            return error.InvalidSessionState;
        return self.pollSession(session_value, stream_buffer);
    }

    fn pollSession(
        self: *Client,
        session_value: *Session,
        stream_buffer: []u8,
    ) Error!?Event {
        try self.ensureConnectionOpen();
        session_value.control.bindFlow(session_value.streams.flow);
        defer _ = connection_lifecycle.observe(&session_value.control, &self.h3, &session_value.streams);
        connection_lifecycle.observeGoAway(&session_value.control, &self.h3);
        const session_id = session_value.session_id;
        // Retain the detached CONNECT association until removal: late bytes
        // after CLOSE still require H3_MESSAGE_ERROR on this stream.
        const control_event = session_value.control.pollOnce(
            &self.h3.established.connection,
        ) catch |err| switch (err) {
            error.PacingLimited,
            error.CongestionLimited,
            error.FlowControlBlocked,
            => return null,
            error.InvalidCapsule, error.FlowControlViolation => {
                _ = session_value.control.tryRejectInvalidCapsule(
                    &self.h3.established.connection,
                ) catch |rejection_err| switch (rejection_err) {
                    error.PacingLimited,
                    error.CongestionLimited,
                    error.FlowControlBlocked,
                    => return null,
                    else => return rejection_err,
                };
                session_value.close_response_pending = false;
                session_value.control.capsule_error_reported = true;
                return err;
            },
            else => {
                try http3.runtime.closeConnectionForProtocolError(
                    &self.h3.established.connection,
                    err,
                );
                return err;
            },
        };
        if (control_event) |event| {
            if (event == .closed and
                !session_value.control.local_close_sent and
                !session_value.control.local_close_failed)
            {
                session_value.close_response_pending = true;
            }
            return .{ .session = event };
        }
        const cleanup = terminal.advanceOnce(
            &self.h3,
            &session_value.control,
            &session_value.streams,
            &session_value.close_response_pending,
            &session_value.close_state,
            &session_value.drain_state,
        ) catch |err| switch (err) {
            error.PacingLimited,
            error.CongestionLimited,
            error.FlowControlBlocked,
            => return null,
            else => return err,
        };
        if (cleanup == .submitted or session_value.control.state.closed or session_value.control.local_close_started) {
            return null;
        }
        if (try incremental_stream.pollOnceShared(
            &self.h3.established.connection,
            &session_value.streams,
            session_id,
            stream_buffer,
            self.sessionLookup(),
        )) |event| return .{ .stream = event };
        if (try self.h3.pollConnectDatagram(session_id.value)) |datagram| {
            return .{ .datagram = datagram };
        }
        return null;
    }

    /// Return one already-buffered event from any active Session. The stable
    /// Session-ID cursor survives hash-map rehashes and advances only when a
    /// producer yields an event, preventing one continuously ready Session
    /// from starving its siblings.
    pub fn pollAny(
        self: *Client,
        stream_buffer: []u8,
    ) Error!?AnyEvent {
        try self.ensureConnectionOpen();
        if (stream_buffer.len == 0) return error.BufferTooShort;
        return round_robin.poll(
            u62,
            @TypeOf(self.sessions),
            AnyEvent,
            &self.sessions,
            &self.last_ready_session_id,
            .{ .client = self, .stream_buffer = stream_buffer },
            struct {
                fn run(
                    context: anytype,
                    session_id: u62,
                    session_ptr: **Session,
                ) Error!?AnyEvent {
                    const event = (try context.client.pollSession(
                        session_ptr.*,
                        context.stream_buffer,
                    )) orelse return null;
                    return .{
                        .session_id = .init(session_id),
                        .event = event,
                    };
                }
            }.run,
        );
    }

    pub fn receiveWithDeadline(
        self: *Client,
        session_id: webtransport.SessionId,
        stream_buffer: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!Event {
        defer _ = self.observeConnection();
        _ = try deadline_policy.usableAwake(
            self.h3.established.connection.endpoint.io,
            deadline,
        );
        while (true) {
            if (try self.poll(session_id, stream_buffer)) |event| return event;
            try self.h3.receiveDetachedResponseProgressWithDeadline(
                session_id.value,
                deadline,
            );
        }
    }

    pub fn receiveWithTimeout(
        self: *Client,
        session_id: webtransport.SessionId,
        stream_buffer: []u8,
        timeout: std.Io.Duration,
    ) TimeoutError!Event {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveWithDeadline(
            session_id,
            stream_buffer,
            .fromNow(self.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    pub fn receiveAnyWithDeadline(
        self: *Client,
        stream_buffer: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) TimeoutError!AnyEvent {
        defer _ = self.observeConnection();
        _ = try deadline_policy.usableAwake(
            self.h3.established.connection.endpoint.io,
            deadline,
        );
        while (true) {
            if (try self.pollAny(stream_buffer)) |event| return event;
            const session_id = self.firstSessionId() orelse
                return error.InvalidSessionState;
            try self.h3.receiveDetachedResponseProgressWithDeadline(
                session_id,
                deadline,
            );
        }
    }

    pub fn receiveAnyWithTimeout(
        self: *Client,
        stream_buffer: []u8,
        timeout: std.Io.Duration,
    ) TimeoutError!AnyEvent {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveAnyWithDeadline(
            stream_buffer,
            .fromNow(self.h3.established.connection.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    fn firstSessionId(self: *const Client) ?u62 {
        var iterator = self.sessions.keyIterator();
        return if (iterator.next()) |key| key.* else null;
    }

    pub const testing = struct {
        const ReadyProbe = struct {
            ready: []const u62,

            fn poll(
                self: *const ReadyProbe,
                session_id: u62,
                _: **Session,
            ) Error!?u62 {
                if (std.mem.indexOfScalar(
                    u62,
                    self.ready,
                    session_id,
                ) == null) return null;
                return session_id;
            }
        };

        pub fn pollReadySessionId(
            client: *Client,
            ready: []const u62,
        ) Error!?u62 {
            var probe = ReadyProbe{ .ready = ready };
            return round_robin.poll(
                u62,
                @TypeOf(client.sessions),
                u62,
                &client.sessions,
                &client.last_ready_session_id,
                &probe,
                ReadyProbe.poll,
            );
        }
    };

    fn sessionLookup(self: *const Client) stream_association.SessionLookup {
        return .{
            .context = self,
            .scope = 0,
            .containsFn = containsSession,
        };
    }

    fn earlyOwners(self: *const Client) early_streams.Owners {
        return .{
            .sessions = self.sessionLookup(),
            .ownsStreamFn = ownsActiveStream,
        };
    }

    fn ownsActiveStream(
        context: *const anyopaque,
        _: u64,
        stream_id: u62,
    ) bool {
        const self: *const Client = @ptrCast(@alignCast(context));
        var sessions = self.sessions.valueIterator();
        while (sessions.next()) |session_ptr| {
            if (session_ptr.*.streams.get(stream_id) != null) return true;
        }
        return false;
    }

    fn containsSession(
        context: *const anyopaque,
        _: u64,
        session_id: u62,
    ) bool {
        const self: *const Client = @ptrCast(@alignCast(context));
        return self.sessions.contains(session_id) or self.pending_open_cleanup.contains(session_id);
    }
};

fn validateSessionOptions(options: SessionOptions) Error!void {
    if (options.authority.len == 0 or options.path.len == 0 or
        options.max_streams == 0)
    {
        return error.InvalidConnect;
    }
    try connect_headers.validate(options.headers, .request);
    try application_protocol.validateRequestPolicy(options.application_protocols, options.headers);
}

fn resolvedH3Options(
    options: http3.runtime.HandshakeClientOptions,
    initial: ?webtransport.flow_control.Limits,
    required: bool,
) Error!http3.runtime.HandshakeClientOptions {
    return @import("connect/options.zig").client(options, .{ .initial_flow_limits = initial, .require_session_flow_control = required });
}

test "WebTransport endpoint option normalization preserves resolver" {
    const Resolver = struct {
        fn resolve(
            _: *anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            _: []const u8,
            _: u16,
            _: ?std.Io.Clock.Timestamp,
        ) http3.runtime.AddressResolver.ResolveError![]net.IpAddress {
            return error.UnknownHostName;
        }
    };
    var context: u8 = 0;
    const resolved = try resolvedH3Options(.{
        .handshake = .{
            .original_destination_connection_id = "origin",
            .local_connection_id = "local",
        },
        .address_resolver = .{
            .context = &context,
            .resolve = Resolver.resolve,
        },
    }, .{ .data = 0, .bidi = 1, .uni = 0 }, false);
    try std.testing.expectEqual(
        @intFromPtr(&context),
        @intFromPtr(resolved.address_resolver.?.context),
    );
    try std.testing.expect(
        resolved.session.local_settings.enable_connect_protocol,
    );
    try std.testing.expectEqual(@as(u64, 0), resolved.session.local_settings.webtransport_initial_max_data);
    try std.testing.expectEqual(@as(u64, 0), resolved.session.local_settings.webtransport_initial_max_streams_uni);
}

test "WebTransport endpoint URI routes through configured SOCKS5" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    try std.testing.expectError(
        error.InvalidProxyPort,
        Client.connectUri(
            std.testing.allocator,
            threaded.io(),
            .{ .ip4 = .loopback(0) },
            "https://proxy-only.invalid/wt",
            .{
                .h3 = .{ .handshake = .{
                    .original_destination_connection_id = "origin",
                    .local_connection_id = "local",
                } },
                .socks5_proxy = .{ .host = "127.0.0.1", .port = 0 },
            },
        ),
    );
}

fn validateSuccessfulResponse(
    response: http3.DecodedResponseHead,
) Error!void {
    if (response.status < 200 or response.status >= 300) {
        return error.SessionRejected;
    }
    try connect_headers.validateOptionalCapsule(response.headers);
}

fn findHeader(
    headers: []const http3.Qpack.HeaderField,
    name: []const u8,
) ?[]const u8 {
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) return header.value;
    }
    return null;
}

test {
    _ = @import("endpoint_client/receive_credit_tests.zig");
    _ = @import("endpoint_client/terminal_tests.zig");
    _ = @import("endpoint_client/connection_close_tests.zig");
    _ = @import("endpoint_client/flow_tests.zig");
}
