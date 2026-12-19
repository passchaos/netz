//! Keep established endpoint settings separate from initial FEC policy storage.
const std = @import("std");
pub fn Type(comptime Options: type) type {
    const fields = std.meta.fields(Options);
    var names: [fields.len - 1][]const u8 = undefined;
    var types: [fields.len - 1]type = undefined;
    var attributes: [fields.len - 1]std.builtin.Type.StructField.Attributes = undefined;
    var index: usize = 0;
    for (fields) |field| {
        if (std.mem.eql(u8, field.name, "fec_policy")) continue;
        names[index] = field.name;
        types[index] = field.type;
        attributes[index] = .{ .@"comptime" = field.is_comptime, .@"align" = field.alignment, .default_value_ptr = field.default_value_ptr };
        index += 1;
    }
    std.debug.assert(index == names.len);
    return @Struct(.auto, null, &names, &types, &attributes);
}
pub fn copy(options: anytype) Type(@TypeOf(options)) {
    var result: Type(@TypeOf(options)) = undefined;
    inline for (std.meta.fields(@TypeOf(result))) |field| {
        @field(result, field.name) = @field(options, field.name);
    }
    return result;
}
