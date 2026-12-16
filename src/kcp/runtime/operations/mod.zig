pub const acquire = @import("guard.zig").acquire;
pub const next = @import("guard.zig").next;
pub const release = @import("guard.zig").release;
pub const read = @import("read.zig").run;
test {
    _ = @import("scoped_test.zig");
    _ = @import("reentry_test.zig");
    _ = @import("clock_test.zig");
    _ = @import("guard_test.zig");
}
