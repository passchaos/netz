//! Forward-proxy head preparation shares the buffered request's URI policy.
const std = @import("std");
const runtime = @import("../runtime.zig");
const deadline_policy = runtime.deadline_policy;

pub fn start(
    client: *runtime.Client,
    uri_text: []const u8,
    options: runtime.StreamingRequestOptions,
    proxy: runtime.ProxyOptions,
) runtime.Error!runtime.RequestWriter {
    return startBefore(client, uri_text, options, proxy, null);
}

pub fn startWithDeadline(
    client: *runtime.Client,
    uri_text: []const u8,
    options: runtime.StreamingRequestOptions,
    proxy: runtime.ProxyOptions,
    deadline: std.Io.Clock.Timestamp,
) runtime.Error!runtime.RequestWriter {
    _ = try deadline_policy.usableAwake(client.io, deadline);
    return startBefore(client, uri_text, options, proxy, deadline);
}

pub fn startWithTimeout(
    client: *runtime.Client,
    uri_text: []const u8,
    options: runtime.StreamingRequestOptions,
    proxy: runtime.ProxyOptions,
    timeout: std.Io.Duration,
) runtime.Error!runtime.RequestWriter {
    return startWithDeadline(client, uri_text, options, proxy, (try deadline_policy.fromTimeout(client.io, timeout)).?);
}

fn startBefore(
    client: *runtime.Client,
    uri_text: []const u8,
    options: runtime.StreamingRequestOptions,
    proxy: runtime.ProxyOptions,
    deadline: ?std.Io.Clock.Timestamp,
) runtime.Error!runtime.RequestWriter {
    var prepared = try runtime.PreparedForwardProxyRequest.init(client.allocator, uri_text, .{
        .method = options.method,
        .headers = options.headers,
    }, proxy);
    defer prepared.deinit();
    var streaming = options;
    streaming.target = prepared.options.target;
    streaming.host = prepared.options.host;
    streaming.headers = prepared.options.headers;
    // startRequest serializes the head and owns its trailer declarations in
    // the client scratch before the temporary URI/header storage is released.
    return if (deadline) |until|
        client.startRequestWithDeadline(streaming, until)
    else
        client.startRequest(streaming);
}

test {
    _ = @import("forward_proxy_streaming_tests.zig");
}
