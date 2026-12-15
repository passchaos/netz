//! Native authenticated UDP owner. Operations on one endpoint are serialized
//! by its caller; independent endpoints can run on concurrent std.Io tasks.
pub const Endpoint = @import("endpoint.zig").Endpoint;
pub const Connection = @import("connection.zig").Connection;
pub const Options = @import("types.zig").Options;
pub const Event = @import("types.zig").Event;
pub const Stats = @import("types.zig").Stats;
test {
    _ = @import("runtime_test.zig");
}
