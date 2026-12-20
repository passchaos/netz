pub const Policy = @import("policy.zig").Policy;
pub const set = @import("policy.zig").set;
pub const get = @import("policy.zig").get;
pub const updateParity = @import("parity.zig").update;
pub const inputArq = @import("input.zig").input;
pub const inputArqMode = @import("input.zig").inputMode;
pub const feedback = @import("feedback/mod.zig");
test {
    _ = @import("spacing_test.zig");
    _ = @import("timing_test.zig");
    _ = @import("acknowledged_test.zig");
    _ = @import("policy_test.zig");
    _ = @import("initial_test.zig");
    _ = @import("partial_test.zig");
    _ = @import("deferred_test.zig");
    _ = @import("service_test.zig");
}
