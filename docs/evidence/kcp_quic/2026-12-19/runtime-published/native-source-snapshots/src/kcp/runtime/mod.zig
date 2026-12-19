//! Concurrent authenticated UDP connections with shared receive/timer ownership.
pub const Endpoint = @import("endpoint.zig").Endpoint;
pub const Connection = @import("connection.zig").Connection;
pub const Options = @import("types.zig").Options;
pub const NotificationPolicy = @import("types.zig").NotificationPolicy;
pub const Event = @import("types.zig").Event;
pub const Stats = @import("types.zig").Stats;
pub const WriteRateLimit = @import("rates/mod.zig").Config;
pub const FecPolicy = @import("protection/mod.zig").Policy;
test {
    _ = @import("ack_boundary_test.zig");
    _ = @import("compact_test.zig");
    _ = @import("key_update_test.zig");
    _ = @import("waiters/mod.zig");
    _ = @import("socket_wait_test.zig");
    _ = @import("runtime_test.zig");
    _ = @import("concurrency_test.zig");
    _ = @import("lifecycle_test.zig");
    _ = @import("close_test.zig");
    _ = @import("ack_fec_test.zig");
    _ = @import("fast_socket.zig");
    _ = @import("fast_socket_test.zig");
    _ = @import("handshake_retry_test.zig");
    _ = @import("source_info.zig");
    _ = @import("source_socket.zig");
    _ = @import("source_test.zig");
    _ = @import("timer_test.zig");
    _ = @import("generation_test.zig");
    _ = @import("udp/batch_test.zig");
    _ = @import("udp/prompt_test.zig");
    _ = @import("udp/options_test.zig");
    _ = @import("udp/reader_test.zig");
    _ = @import("udp/progress_test.zig");
    _ = @import("datagrams_test.zig");
    _ = @import("rates/mod.zig");
    _ = @import("operations/mod.zig");
    _ = @import("protection/mod.zig");
}
