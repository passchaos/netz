//! Instance-owned accepted-application-byte rate control.
pub const Config = @import("bucket.zig").Config;
pub const Store = @import("limits.zig").Store;
pub const remove = @import("limits.zig").remove;
pub const set = @import("limits.zig").set;
pub const get = @import("limits.zig").get;
pub const submit = @import("limits.zig").submit;
test {
    _ = @import("bucket.zig");
    _ = @import("runtime_test.zig");
    _ = @import("lifecycle_test.zig");
}
