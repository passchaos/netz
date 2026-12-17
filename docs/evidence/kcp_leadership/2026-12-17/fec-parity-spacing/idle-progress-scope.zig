const std = @import("std");
const Link = @import("kcp/fec/parity/link.zig").State;
test "idle progress requires fresh clean qualification" {
    var link: Link = .{};
    for (0..31) |_| link.progress(true, 100);
    link.progress(true, 1101);
    try std.testing.expect(!link.ready(1101));
    try std.testing.expectEqual(@as(u8, 1), link.clean);
}
