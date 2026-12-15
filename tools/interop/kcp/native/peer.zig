const std = @import("std");
pub fn main(init: std.process.Init) !void {
    return @import("kcp_workload").run(init, @import("transport.zig"));
}
