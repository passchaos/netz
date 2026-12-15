//! Standard AEAD building blocks for the native UDP connection layer.
pub const Opened = @import("context.zig").Opened;
pub const Context = @import("context.zig").Context;
pub const Limits = @import("context.zig").Limits;
pub const Suite = @import("keys.zig").Suite;
pub const Role = @import("keys.zig").Role;
pub const wire = @import("wire.zig");
test {
    _ = @import("replay.zig");
    _ = @import("context_test.zig");
}
